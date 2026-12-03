import argparse
import getpass
import hashlib
import json
import os
import re
import subprocess
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from tempfile import TemporaryDirectory

from psycopg.conninfo import conninfo_to_dict
from psycopg.types.json import Jsonb

from online import FILE_NAME, ROOT, audit, backup, connect, get_file, object_key, password_hash, put_file, storage


def inventory(source):
    rows = json.loads((source / 'data' / 'appointments.json').read_text(encoding='utf-8-sig'))
    dossier_file = source / 'data' / 'dossiers.json'
    dossiers = json.loads(dossier_file.read_text(encoding='utf-8-sig')) if dossier_file.exists() else {}
    if not isinstance(rows, list) or not isinstance(dossiers, dict):
        raise ValueError('Invalid legacy database structure.')
    ids = [row['id'] for row in rows]
    if any(not isinstance(item, str) or not item for item in ids) or len(ids) != len(set(ids)):
        raise ValueError('Missing or duplicate appointment IDs.')
    files = {}
    for category in ('pdfs', 'documents'):
        for file in (source / category).iterdir() if (source / category).is_dir() else ():
            if file.is_file() and file.suffix.lower() == '.pdf':
                if not FILE_NAME.fullmatch(file.name):
                    raise ValueError('A legacy PDF filename requires review.')
                files[f'{category}/{file.name}'] = file
    references = {f"pdfs/{row['pdf']}" for row in rows if row.get('pdf')}
    references.update(f"documents/{doc['file']}" for d in dossiers.values() for doc in d['documents'].values())
    if references.difference(files):
        raise ValueError(f'{len(references.difference(files))} referenced PDFs are missing.')
    manifest = {key: hashlib.sha256(file.read_bytes()).hexdigest() for key, file in files.items()}
    print(f'{len(rows)} appointments, {len(dossiers)} saved dossiers, {len(files)} PDFs, '
          f'{len(files.keys() - references)} historical PDFs.')
    return rows, dossiers, files, manifest


def migrate(source, commit):
    rows, dossiers, files, manifest = inventory(source)
    if not commit:
        return
    with connect() as db:
        current = db.execute('SELECT * FROM workspace WHERE id=1 FOR UPDATE').fetchone()
        if current['imported'] or current['rows'] or current['dossiers'] or current['revision']:
            raise ValueError('Migration requires an unused workspace.')
        for key, file in files.items():
            content = file.read_bytes()
            if hashlib.sha256(content).hexdigest() != manifest[key]:
                raise ValueError('A source PDF changed; restart migration from a frozen copy.')
            put_file(db, key, content)
        db.execute('UPDATE workspace SET rows=%s, dossiers=%s, revision=revision+1, imported=true WHERE id=1',
                   (Jsonb(rows), Jsonb(dossiers)))
        audit(db, 'migration', 'Import des données locales', f'{len(rows)} RDV / {len(files)} PDF')
    print('Migration committed.')


def backup_snapshot(destination):
    destination.mkdir(parents=True, exist_ok=True)
    dump = destination / 'database.dump'
    documents = destination / 'documents.zip'
    # Export the same snapshot for both artifacts, even while staff are editing.
    with connect() as db:
        db.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY')
        snapshot = db.execute('SELECT pg_export_snapshot() AS id').fetchone()['id']
        params = conninfo_to_dict(os.environ['DATABASE_URL'])
        if any('\n' in value or '\r' in value for value in params.values()):
            raise ValueError('Invalid database connection parameters for backup.')
        with TemporaryDirectory() as temp:
            service = Path(temp) / 'pg_service.conf'
            service.touch(mode=0o600)
            service.write_text('[rdv_backup]\n' + ''.join(f'{k}={v}\n' for k, v in params.items()),
                               encoding='utf-8')
            env = {**os.environ, 'PGSERVICEFILE': str(service), 'PGSERVICE': 'rdv_backup'}
            command = ['pg_dump', '--format=custom', '--snapshot', snapshot, '--file', str(dump)]
            if os.environ.get('RDV_DB_SCHEMA') == 'rdv':
                command.extend(['--schema=rdv', '--no-owner', '--no-privileges'])
            subprocess.run(command, check=True, env=env)
        backup(db, documents)


def automated_backup():
    destination = os.environ['S3_BACKUP_BUCKET']
    if destination == os.environ['S3_BUCKET']:
        raise ValueError('Use a separate private backup bucket.')
    stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    with TemporaryDirectory() as temp:
        backup_snapshot(Path(temp))
        dump = Path(temp) / 'database.dump'
        documents = Path(temp) / 'documents.zip'
        client = storage()
        client.upload_file(str(dump), destination, f'{stamp}/database.dump')
        client.upload_file(str(documents), destination, f'{stamp}/documents.zip')
        client.put_object(Bucket=destination, Key=f'{stamp}/complete', Body=b'')
    print(f'Backup completed: {stamp}')



def restore_files(source):
    client = storage()
    with connect() as db, zipfile.ZipFile(source) as archive:
        entries = db.execute('SELECT path, sha256 FROM files ORDER BY path').fetchall()
        for entry in entries:
            info = archive.getinfo(entry['path'])
            with archive.open(info) as content:
                digest = hashlib.file_digest(content, 'sha256').hexdigest()
            if digest != entry['sha256']:
                raise ValueError('Backup does not match the restored database.')
        for entry in entries:
            with archive.open(entry['path']) as content:
                client.upload_fileobj(content, os.environ['S3_BUCKET'],
                                      object_key(entry['path'], entry['sha256']),
                                      ExtraArgs={'ContentType': 'application/pdf'})
        db.execute('DELETE FROM sessions')
    print(f'Restored {len(entries)} PDF objects and revoked previous sessions.')


def main():
    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(dest='command', required=True)
    commands.add_parser('init')
    bootstrap = commands.add_parser('admin')
    bootstrap.add_argument('username')
    migration = commands.add_parser('migrate')
    migration.add_argument('source', type=Path)
    migration.add_argument('--commit', action='store_true')
    commands.add_parser('backup')
    snapshot = commands.add_parser('snapshot')
    snapshot.add_argument('destination', type=Path)
    commands.add_parser('verify-storage')
    restore = commands.add_parser('restore-files')
    restore.add_argument('source', type=Path)
    args = parser.parse_args()
    if args.command == 'init':
        with connect() as db:
            if os.environ.get('RDV_DB_SCHEMA') == 'rdv':
                db.execute('CREATE SCHEMA IF NOT EXISTS rdv')
                db.execute('REVOKE ALL ON SCHEMA rdv FROM PUBLIC')
            db.execute((ROOT / 'schema.sql').read_text(encoding='utf-8-sig'))
    elif args.command == 'admin':
        name = args.username.lower()
        if not re.fullmatch(r'[a-z0-9_.-]{3,64}', name):
            raise ValueError('Invalid username.')
        password = getpass.getpass('New password (12 or more characters): ')
        if password != getpass.getpass('Confirm password: '):
            raise ValueError('Passwords differ.')
        with connect() as db:
            db.execute('LOCK TABLE accounts IN SHARE ROW EXCLUSIVE MODE')
            if db.execute("SELECT 1 FROM accounts WHERE role='ADMIN' AND active").fetchone():
                raise ValueError('An active administrator already exists.')
            db.execute("INSERT INTO accounts (username,password,role) VALUES (%s,%s,'ADMIN')",
                       (name, password_hash(password)))
            audit(db, name, 'Création du premier administrateur')
    elif args.command == 'migrate':
        migrate(args.source, args.commit)
    elif args.command == 'snapshot':
        backup_snapshot(args.destination)
    elif args.command == 'verify-storage':
        with connect() as db:
            entries = db.execute('SELECT path, sha256 FROM files').fetchall()
        for entry in entries:
            content = get_file(entry['path'], entry['sha256'])
            if hashlib.sha256(content).hexdigest() != entry['sha256']:
                raise ValueError('An uploaded PDF does not match its recorded checksum.')
        print(f'Verified {len(entries)} stored PDFs.')
    elif args.command == 'restore-files':
        restore_files(args.source)
    else:
        automated_backup()


if __name__ == '__main__':
    main()
