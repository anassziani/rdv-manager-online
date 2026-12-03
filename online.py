import base64
import csv
import hashlib
import io
import json
import os
import re
import secrets
import time
import uuid
import zipfile
from datetime import date, datetime
from pathlib import Path
from zoneinfo import ZoneInfo

import boto3
import psycopg
from argon2 import PasswordHasher
from argon2.exceptions import VerificationError
from flask import Flask, Response, abort, g, jsonify, redirect, request, send_file, send_from_directory
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb
from pypdf import PdfReader
from pypdf.errors import PdfReadError
from werkzeug.middleware.proxy_fix import ProxyFix

from legacy import DOCUMENT_TYPES, DOSSIER_STATUSES, catalogue, clock, dossier_id, duplicate, parse_pdf

ROOT = Path(__file__).resolve().parent
app = Flask(__name__, static_folder=None)
app.config['MAX_CONTENT_LENGTH'] = 30 * 1024 * 1024
if os.environ.get('RDV_PROXY') == '1':
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1)
LOCAL = os.environ.get('RDV_INSECURE_LOCAL') == '1'
COOKIE = 'rdv_session' if LOCAL else '__Host-rdv_session'
PASSWORDS = PasswordHasher()
DUMMY_HASH = PASSWORDS.hash(secrets.token_urlsafe(32))
FILE_NAME = re.compile(r'[a-f0-9-]+\.pdf')
TIMEZONE = ZoneInfo(os.environ.get('RDV_TIMEZONE', 'Africa/Casablanca'))


def connect():
    db = psycopg.connect(os.environ['DATABASE_URL'], row_factory=dict_row, connect_timeout=10)
    if os.environ.get('RDV_DB_SCHEMA') == 'rdv':
        try:
            db.execute('SET search_path TO rdv, pg_catalog')
            db.commit()
        except Exception:
            db.close()
            raise
    return db


def storage():
    return boto3.client('s3', endpoint_url=os.environ.get('S3_ENDPOINT_URL'))


def object_key(path, digest):
    return f"rdv/{digest}/{path}"


def put_file(db, path, content):
    digest = hashlib.sha256(content).hexdigest()
    existing = db.execute('SELECT sha256 FROM files WHERE path = %s', (path,)).fetchone()
    if existing:
        if existing['sha256'] != digest:
            raise ValueError('Collision de fichiers.')
        return
    storage().put_object(Bucket=os.environ['S3_BUCKET'], Key=object_key(path, digest),
                         Body=content, ContentType='application/pdf')
    db.execute('INSERT INTO files VALUES (%s, %s)', (path, digest))


def get_file(path, digest):
    result = storage().get_object(Bucket=os.environ['S3_BUCKET'], Key=object_key(path, digest))
    with result['Body'] as stream:
        return stream.read()


def token_hash(token):
    return hashlib.sha256(token.encode()).hexdigest()


def account(db, token):
    return db.execute(
        '''SELECT a.* FROM accounts a JOIN sessions s ON a.username = s.username
           WHERE s.token = %s AND s.expires > now() AND a.active AND s.generation = a.generation''',
        (token_hash(token),),
    ).fetchone()


def audit(db, actor, action, target=''):
    db.execute('INSERT INTO audit (actor, action, target) VALUES (%s, %s, %s)', (actor, action, target))


def admin(user):
    return user['role'] == 'ADMIN'


def allowed(user, country):
    return admin(user) or country in user['countries']


def visible(db, user):
    current = db.execute('SELECT * FROM workspace WHERE id = 1').fetchone()
    rows = [row for row in current['rows'] if allowed(user, row.get('country'))]
    dossiers = catalogue(current['rows'], current['dossiers'])
    return current, rows, {key: d for key, d in dossiers.items() if allowed(user, d['country'])}


@app.before_request
def authorize():
    if request.method == 'POST':
        origin = os.environ.get('RDV_ORIGIN') or os.environ.get('RENDER_EXTERNAL_URL')
        railway_domain = os.environ.get('RAILWAY_PUBLIC_DOMAIN')
        if not origin and railway_domain:
            origin = f'https://{railway_domain}'
        if not origin or request.headers.get('Origin') != origin or not request.is_json:
            abort(403)
        if not isinstance(request.get_json(), dict):
            abort(400)
    if request.path in ('/login', '/health') or request.path.startswith('/flags/'):
        return
    g.token = request.cookies.get(COOKIE, '')
    with connect() as db:
        g.user = account(db, g.token)
    if g.user is None:
        if request.path == '/':
            return redirect('/login')
        abort(401)


@app.after_request
def headers(response):
    response.headers.update({
        'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff',
        'X-Frame-Options': 'DENY', 'Referrer-Policy': 'no-referrer',
        'Content-Security-Policy': "default-src 'self'; script-src 'self' 'unsafe-inline'; "
                                   "style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
                                   "object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
    })
    if not LOCAL:
        response.headers['Strict-Transport-Security'] = 'max-age=31536000'
    return response


@app.errorhandler(400)
@app.errorhandler(401)
@app.errorhandler(403)
@app.errorhandler(404)
@app.errorhandler(409)
@app.errorhandler(413)
def http_error(error):
    messages = {400: 'Requête invalide.', 401: 'Session expirée.', 403: 'Accès refusé.',
                404: 'Élément introuvable.', 409: 'Les données ont changé. Actualisez puis réessayez.',
                413: 'Fichier trop volumineux.'}
    return jsonify(error=messages[error.code]), error.code


@app.errorhandler(ValueError)
@app.errorhandler(KeyError)
@app.errorhandler(TypeError)
def invalid(error):
    return jsonify(error='Données invalides. Vérifiez les champs et le PDF.'), 400


@app.get('/health')
def health():
    if not os.environ.get('DATABASE_URL', '').strip():
        return {'ok': False, 'reason': 'database_config_missing'}, 503
    try:
        with connect() as db:
            initialized = db.execute('SELECT id FROM workspace WHERE id = 1').fetchone()
    except psycopg.errors.UndefinedTable:
        return {'ok': False, 'reason': 'database_schema_missing'}, 503
    except (psycopg.Error, ValueError):
        return {'ok': False, 'reason': 'database_unavailable'}, 503
    if not initialized:
        return {'ok': False, 'reason': 'database_schema_missing'}, 503
    return {'ok': True}


@app.get('/login')
def login_page():
    return send_from_directory(ROOT, 'login.html')


@app.post('/login')
def login():
    body = request.get_json()
    name = str(body.get('username', '')).strip().lower()
    password = str(body.get('password', ''))
    if len(password) > 256 or len(name) > 64:
        abort(400)
    with connect() as db:
        attempt = db.execute(
            """INSERT INTO attempts VALUES (%s, 1, now()) ON CONFLICT (address)
            DO UPDATE SET count = CASE WHEN attempts.started < now() - interval '10 minutes'
                                      THEN 1 ELSE attempts.count + 1 END,
                          started = CASE WHEN attempts.started < now() - interval '10 minutes'
                                        THEN now() ELSE attempts.started END
            RETURNING count""", (request.remote_addr or 'unknown',)
        ).fetchone()
    if attempt['count'] > 15:
        return jsonify(error='Trop de tentatives. Réessayez dans dix minutes.'), 429
    with connect() as db:
        user = db.execute('SELECT * FROM accounts WHERE username = %s', (name,)).fetchone()
        try:
            PASSWORDS.verify(user['password'] if user else DUMMY_HASH, password)
        except VerificationError:
            abort(401)
        if not user or not user['active']:
            abort(401)
        token = secrets.token_urlsafe(32)
        db.execute("""INSERT INTO sessions (token, username, generation, expires)
                      VALUES (%s, %s, %s, now() + interval '12 hours')""",
                   (token_hash(token), name, user['generation']))
        audit(db, name, 'Connexion')
    response = jsonify(ok=True)
    response.set_cookie(COOKIE, token, secure=not LOCAL, httponly=True, samesite='Strict', path='/', max_age=43200)
    return response


@app.post('/api/logout')
def logout():
    with connect() as db:
        db.execute('DELETE FROM sessions WHERE token = %s', (token_hash(g.token),))
        audit(db, g.user['username'], 'Déconnexion')
    response = jsonify(ok=True)
    response.delete_cookie(COOKIE, secure=not LOCAL, httponly=True, samesite='Strict', path='/')
    return response


def password_hash(password):
    if not isinstance(password, str) or not 12 <= len(password) <= 256:
        raise ValueError('Mot de passe invalide.')
    return PASSWORDS.hash(password)


@app.post('/api/password')
def change_password():
    body = request.get_json()
    with connect() as db:
        db.execute('LOCK TABLE accounts IN SHARE ROW EXCLUSIVE MODE')
        user = account(db, g.token)
        if not user:
            abort(401)
        try:
            PASSWORDS.verify(user['password'], str(body['old'])[:257])
        except VerificationError:
            abort(403)
        db.execute('UPDATE accounts SET password = %s, generation = generation + 1 WHERE username = %s',
                   (password_hash(body['password']), user['username']))
        audit(db, user['username'], 'Mot de passe changé')
    return {'ok': True}


@app.route('/api/accounts', methods=['GET', 'POST'])
def accounts():
    with connect() as db:
        if request.method == 'POST':
            db.execute('LOCK TABLE accounts IN SHARE ROW EXCLUSIVE MODE')
        user = account(db, g.token)
        if not user or not admin(user):
            abort(403)
        if request.method == 'GET':
            return {'accounts': db.execute(
                'SELECT username, role, active, countries, edit, upload FROM accounts ORDER BY username'
            ).fetchall()}
        body = request.get_json()
        name = body['username'].strip().lower()
        if not re.fullmatch(r'[a-z0-9_.-]{3,64}', name) or name == user['username']:
            abort(400)
        operation = body['operation']
        if operation == 'delete':
            if not db.execute('DELETE FROM accounts WHERE username = %s', (name,)).rowcount:
                abort(404)
        elif operation in ('create', 'update'):
            role = body['role']
            countries = body.get('countries', [])
            if role not in ('ADMIN', 'USER') or not isinstance(countries, list) or any(
                not isinstance(value, str) or not 1 <= len(value) <= 100 for value in countries
            ):
                abort(400)
            options = (role, body.get('active') is True, countries,
                       body.get('edit') is True, body.get('upload') is True)
            if operation == 'create':
                result = db.execute(
                    '''INSERT INTO accounts (username, password, role, active, countries, edit, upload)
                       VALUES (%s, %s, %s, %s, %s, %s, %s) ON CONFLICT DO NOTHING''',
                    (name, password_hash(body['password']), *options),
                )
            else:
                hashed = password_hash(body['password']) if body.get('password') else None
                result = db.execute(
                    '''UPDATE accounts SET role=%s, active=%s, countries=%s, edit=%s, upload=%s,
                       password=coalesce(%s, password), generation=generation+1 WHERE username=%s''',
                    (*options, hashed, name),
                )
            if not result.rowcount:
                abort(409 if operation == 'create' else 404)
        else:
            abort(400)
        audit(db, user['username'], 'Compte · ' + operation, name)
    return {'ok': True}


@app.get('/')
def home():
    return send_from_directory(ROOT, 'index.html')


@app.get('/flags/<name>')
def flags(name):
    return send_from_directory(ROOT / 'flags', name)


def presence(db, token):
    db.execute("UPDATE sessions SET seen = now() WHERE token = %s AND seen < now() - interval '10 seconds'",
               (token_hash(token),))
    return db.execute(
        """SELECT count(DISTINCT a.username) AS total FROM sessions s JOIN accounts a USING (username)
           WHERE a.active AND a.generation = s.generation AND s.expires > now()
           AND s.seen > now() - interval '30 seconds'"""
    ).fetchone()['total']


@app.get('/api/state')
def state():
    with connect() as db:
        current, rows, dossiers = visible(db, g.user)
        recent = db.execute(
            'SELECT id, happened, actor, action, target FROM audit ORDER BY id DESC LIMIT 50'
        ).fetchall() if admin(g.user) else []
        return {
            'revision': current['revision'], 'rows': [{**r, 'dossier': dossier_id(r)} for r in rows],
            'dossiers': dossiers, 'documentTypes': DOCUMENT_TYPES, 'dossierStatuses': DOSSIER_STATUSES,
            'today': datetime.now(TIMEZONE).date().isoformat(), 'online': presence(db, g.token),
            'recent': [{**event, 'happened': event['happened'].isoformat()} for event in recent],
            'username': g.user['username'], 'admin': admin(g.user),
            'edit': admin(g.user) or g.user['edit'], 'upload': admin(g.user) or g.user['upload'],
        }


@app.get('/api/events')
def events():
    token = g.token

    def stream():
        previous = None
        yield 'retry: 2000\n\n'
        for _ in range(25):
            with connect() as db:
                if not account(db, token):
                    yield 'event: expired\ndata: {}\n\n'
                    return
                current = db.execute('SELECT revision FROM workspace WHERE id = 1').fetchone()['revision']
                signal = (current, presence(db, token), datetime.now(TIMEZONE).date().isoformat())
            if signal != previous:
                yield 'data: ' + json.dumps(signal) + '\n\n'
                previous = signal
            else:
                yield ': heartbeat\n\n'
            time.sleep(1)

    return Response(stream(), mimetype='text/event-stream', headers={'X-Accel-Buffering': 'no'})

def pdf_bytes(body):
    value = base64.b64decode(body['content'], validate=True)
    if len(value) > 20 * 1024 * 1024 or not value.startswith(b'%PDF-'):
        abort(400)
    try:
        if not 1 <= len(PdfReader(io.BytesIO(value)).pages) <= 60:
            abort(400)
    except (ValueError, OSError, PdfReadError):
        abort(400)
    return value


@app.post('/api/<path:action>')
def change(action):
    if action not in {'save', 'delete', 'archive', 'import', 'dossier/status',
                      'document/save', 'document/remove', 'confirmation/save', 'confirmation/remove'}:
        abort(404)
    body = request.get_json()
    with connect() as db:
        db.execute('LOCK TABLE accounts IN SHARE MODE')
        user = account(db, g.token)
        if not user:
            abort(401)
        is_admin = admin(user)
        upload_action = action in {'import', 'document/save', 'confirmation/save'}
        if not (is_admin or (user['upload'] if upload_action else user['edit'])):
            abort(403)
        if action in {'delete', 'document/remove', 'confirmation/remove'} and not is_admin:
            abort(403)
        current = db.execute('SELECT * FROM workspace WHERE id = 1 FOR UPDATE').fetchone()
        if body.get('revision') != current['revision']:
            abort(409)
        rows = current['rows']
        dossiers = catalogue(rows, current['dossiers'])
        target = str(body.get('id', ''))
        result = {'ok': True}
        if action == 'save':
            incoming = body['row']
            target = incoming.get('id', '')
        row = next((record for record in rows if record['id'] == target), None)
        if row and not allowed(user, row.get('country')):
            abort(404)
        if action == 'save':
            if target and not row:
                abort(404)
            edited = dict(row or {'id': uuid.uuid4().hex, 'pdf': '', 'source': 'Saisie manuelle',
                                  'created': datetime.now(TIMEZONE).isoformat()})
            for field in ('name', 'country', 'date', 'time', 'city', 'passport', 'reference', 'visa', 'note'):
                edited[field] = str(incoming.get(field, '')).strip()[:100 if field == 'country' else 2000]
            if not all(edited[k] for k in ('name', 'country', 'date', 'time')):
                abort(400)
            if not allowed(user, edited['country']):
                abort(403)
            edited['date'] = date.fromisoformat(edited['date']).isoformat()
            edited['time'] = clock(edited['time'])
            edited['review'] = incoming.get('review') is True
            edited['archived'] = incoming.get('archived') is True
            if duplicate([r for r in rows if r is not row], edited):
                return jsonify(error='Ce rendez-vous existe déjà.'), 409
            if row:
                rows[rows.index(row)] = edited
            else:
                rows.append(edited)
            target = edited['id']
        elif action in {'delete', 'archive', 'confirmation/save', 'confirmation/remove'}:
            if not row:
                abort(404)
            if action == 'delete':
                rows.remove(row)
            elif action == 'archive':
                row['archived'] = body.get('archived') is True
            elif action == 'confirmation/remove':
                row.update(pdf='', sourceHash='')
            else:
                content = pdf_bytes(body)
                filename = uuid.uuid4().hex + '.pdf'
                put_file(db, 'pdfs/' + filename, content)
                row.update(pdf=filename, sourceHash=hashlib.sha256(content).hexdigest(),
                           source=str(body.get('name', 'PDF'))[:255])
        elif action == 'import':
            content = pdf_bytes(body)
            digest = hashlib.sha256(content).hexdigest()
            try:
                parsed = parse_pdf(content)
            except PdfReadError:
                abort(400)
            if any(not allowed(user, record.get('country')) for record in parsed):
                abort(403)
            same = [r for r in rows if r.get('sourceHash') == digest and allowed(user, r.get('country'))]
            if same:
                return {'added': 0, 'duplicates': len(same), 'review': 0, 'ids': [r['id'] for r in same]}
            filename = uuid.uuid4().hex + '.pdf'
            added, ids = [], []
            for record in parsed:
                existing = duplicate(rows, record)
                if existing:
                    ids.append(existing['id'])
                else:
                    added.append(record)
                    record.update(id=uuid.uuid4().hex, pdf=filename, sourceHash=digest,
                                  source=str(body.get('name', 'PDF'))[:255],
                                  created=datetime.now(TIMEZONE).isoformat())
                    rows.append(record)
            result = {'added': len(added), 'duplicates': len(ids), 'review': sum(r['review'] for r in added),
                      'ids': [r['id'] for r in added] + ids}
            if not added:
                return result
            put_file(db, 'pdfs/' + filename, content)
            target = ','.join(r['id'] for r in added)
        else:
            dossier = dossiers.get(target)
            if not dossier or not allowed(user, dossier['country']):
                abort(404)
            if action == 'dossier/status':
                status = body['status']
                if status not in DOSSIER_STATUSES:
                    abort(400)
                dossier['status'] = status
            else:
                kind = body['kind']
                if kind not in DOCUMENT_TYPES:
                    abort(400)
                documents = dossier['documents']
                if body.get('previous') != (documents.get(kind) or {}).get('file'):
                    abort(409)
                if action == 'document/remove':
                    if kind not in documents:
                        abort(404)
                    del documents[kind]
                else:
                    filename = uuid.uuid4().hex + '.pdf'
                    put_file(db, 'documents/' + filename, pdf_bytes(body))
                    documents[kind] = {'file': filename, 'name': str(body.get('name') or 'Document.pdf')[:255]}
                target += '/' + kind
        db.execute('UPDATE workspace SET rows=%s, dossiers=%s, revision=revision+1 WHERE id=1',
                   (Jsonb(rows), Jsonb(catalogue(rows, dossiers))))
        audit(db, user['username'], action, target)
        return result


@app.get('/<category>/<name>')
def pdf(category, name):
    if category not in {'pdfs', 'documents'} or not FILE_NAME.fullmatch(name):
        abort(404)
    path = category + '/' + name
    with connect() as db:
        current, rows, dossiers = visible(db, g.user)
        if not admin(g.user):
            if category == 'pdfs':
                permitted = any(r.get('pdf') == name for r in rows) and all(
                    allowed(g.user, r.get('country')) for r in current['rows'] if r.get('pdf') == name
                )
            else:
                permitted = any(doc['file'] == name for d in dossiers.values() for doc in d['documents'].values())
            if not permitted:
                abort(404)
        entry = db.execute('SELECT sha256 FROM files WHERE path=%s', (path,)).fetchone()
        if not entry:
            abort(404)
    return send_file(io.BytesIO(get_file(path, entry['sha256'])), mimetype='application/pdf', download_name=name)


@app.get('/api/export')
def export_csv():
    with connect() as db:
        _, rows, _ = visible(db, g.user)
    output = io.StringIO()
    writer = csv.writer(output, delimiter=';')
    writer.writerow(['Pays', 'Client', 'Date', 'Heure', 'Centre', 'Passeport', 'Référence', 'Notes', 'À vérifier', 'Archivé'])
    today = datetime.now(TIMEZONE).date().isoformat()
    for row in sorted(rows, key=lambda r: (r.get('date', ''), r.get('time', ''))):
        if row.get('archived') or (row.get('date') and row['date'] < today):
            continue
        fields = ('country', 'name', 'date', 'time', 'city', 'passport', 'reference', 'note', 'review', 'archived')
        values = [str(row.get(k, '')) for k in fields]
        writer.writerow(["'" + v if v.startswith(('=', '+', '-', '@', '\t', '\r', '\n')) else v for v in values])
    return send_file(io.BytesIO(output.getvalue().encode('utf-8-sig')), mimetype='text/csv',
                     as_attachment=True, download_name='Rendez-vous.csv')


def backup(db, destination):
    current = db.execute('SELECT rows, dossiers FROM workspace WHERE id=1').fetchone()
    entries = db.execute('SELECT path, sha256 FROM files ORDER BY path').fetchall()
    with zipfile.ZipFile(destination, 'w', zipfile.ZIP_DEFLATED) as archive:
        archive.writestr('appointments.json', json.dumps(current['rows'], ensure_ascii=False, indent=2))
        archive.writestr('dossiers.json', json.dumps(current['dossiers'], ensure_ascii=False, indent=2))
        for entry in entries:
            content = get_file(entry['path'], entry['sha256'])
            if hashlib.sha256(content).hexdigest() != entry['sha256']:
                raise ValueError('Le fichier sauvegardé ne correspond pas à son empreinte.')
            archive.writestr(entry['path'], content)


@app.get('/api/backup')
def backup_download():
    from tempfile import TemporaryFile

    if not admin(g.user):
        abort(403)
    output = TemporaryFile()
    try:
        with connect() as db:
            db.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ')
            backup(db, output)
            audit(db, g.user['username'], 'Export sauvegarde')
        output.seek(0)
        return send_file(output, mimetype='application/zip', as_attachment=True, download_name='RDV-sauvegarde.zip')
    except Exception:
        output.close()
        raise


@app.get('/api/dossier/<key>/download')
def dossier_download(key):
    with connect() as db:
        current, rows, dossiers = visible(db, g.user)
        if key not in dossiers:
            abort(404)
        dossier = dossiers[key]
        paths = {'documents/' + doc['file']: DOCUMENT_TYPES.get(kind, kind) + '.pdf'
                 for kind, doc in dossier['documents'].items()}
        all_rows = current['rows']
        for row in rows:
            filename = row.get('pdf')
            if filename and dossier_id(row) == key and all(
                allowed(g.user, other.get('country')) for other in all_rows if other.get('pdf') == filename
            ):
                paths['pdfs/' + filename] = 'Confirmation ' + filename
        entries = db.execute('SELECT path, sha256 FROM files WHERE path = ANY(%s)', (list(paths),)).fetchall()
    output = io.BytesIO()
    with zipfile.ZipFile(output, 'w') as archive:
        for entry in entries:
            archive.writestr(paths[entry['path']], get_file(entry['path'], entry['sha256']))
    output.seek(0)
    return send_file(output, mimetype='application/zip', as_attachment=True, download_name='Dossier-RDV.zip')

@app.get('/api/audit')
def audit_log():
    if not admin(g.user):
        abort(403)
    before = request.args.get('before', type=int)
    with connect() as db:
        entries = db.execute(
            'SELECT * FROM audit WHERE id < coalesce(%s, 9223372036854775807) ORDER BY id DESC LIMIT 50',
            (before,),
        ).fetchall()
    return {'events': [{**event, 'happened': event['happened'].isoformat()} for event in entries]}
