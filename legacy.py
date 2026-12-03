import hashlib, io, json, re, unicodedata
from datetime import datetime
from pypdf import PdfReader

DOSSIER_STATUSES = {'new': 'Non commencé', 'waiting': 'En attente', 'complete': 'Complet'}
DOCUMENT_TYPES = {
    'form': 'Formulaire de visa',
    'letter': 'Lettre de motivation',
    'itinerary': 'Plan de voyage',
    'hotel': 'Réservation d’hôtel',
    'flight': 'Réservation de vol',
}

COUNTRIES = {'Suède': ['suède', 'sweden'], 'Croatie': ['croatie', 'croatia'], 'Malte': ['malte', 'malta'], 'Autriche': ['autriche', 'austria'], 'France': ['france'], 'Espagne': ['espagne', 'spain'], 'Italie': ['italie', 'italy'], 'Allemagne': ['allemagne', 'germany'], 'Portugal': ['portugal'], 'Suisse': ['suisse', 'switzerland'], 'Belgique': ['belgique', 'belgium'], 'Pays-Bas': ['pays-bas', 'netherlands']}


def normalized(value):
    value = unicodedata.normalize('NFKD', value.casefold())
    return ' '.join(''.join(c for c in value if not unicodedata.combining(c)).split())


def dossier_id(row):
    if not row.get('country') or not row.get('name'):
        return None
    passport = re.sub(r'\s+', '', row.get('passport', '')).upper()
    client = [passport]
    if not passport:
        client = [row['id']]
    elif re.search(r'[X*•]{2,}', passport):
        client.append(normalized(row['name']))
    identity = [normalized(row['country']), *client]
    return hashlib.sha256(json.dumps(identity).encode()).hexdigest()


def catalogue(rows, saved):
    dossiers = dict(saved)
    for row in rows:
        key = dossier_id(row)
        if key:
            dossiers[key] = {
                **dossiers.get(key, {}),
                'name': row['name'], 'country': row['country'],
                'passport': row.get('passport', ''),
                'documents': dossiers.get(key, {}).get('documents', {}),
            }
    return dossiers



def clock(value, suffix=''):
    h, m = map(int, value.split(':'))
    if suffix: h = h % 12 + (12 if suffix.lower() == 'pm' else 0)
    if not 0 <= h < 24 or not 0 <= m < 60: raise ValueError('Heure invalide')
    return f'{h:02}:{m:02}'

def parse_pdf(content):
    reader = PdfReader(io.BytesIO(content))
    if len(reader.pages) > 60: raise ValueError('PDF trop long (60 pages maximum).')
    text = '\n'.join(p.extract_text() or '' for p in reader.pages)
    head = text[:2500].lower()
    country = next((c for c, words in COUNTRIES.items() if any(w in head for w in words)), '')
    city = next((c for c in ['Casablanca', 'Tanger', 'Rabat', 'Marrakech', 'Agadir', 'Fès', 'Oujda'] if c.lower() in head), '')
    records = []
    section = text.split('Détails du rendez-vous', 1)[-1]
    section = section.split('Facture')[0].split('Plan')[0].split('Détails de paiement')[0]
    if 'Date du rendez-vous' in text:
        dm = re.search(r'Date du rendez-vous\s+(\d{2}-\d{2}-\d{4})', text)
        hm = re.search(r'Heure du rendez-vous\s+(\d{1,2}:\d{2})\s*(am|pm)?', text)
        pattern = r"([A-ZÀ-Ý][A-ZÀ-Ý \-'’\n]+?)\s+([A-Z]{1,3}[xX\d]+)\s+(\d{1,2}:\d{2})\s*(am|pm)\s+([^\n]+)\s*\n([A-Z]+\d+/\d+)"
        for m in re.finditer(pattern, section):
            name, passport, tm, ampm, visa, ref = m.groups()
            name = ' '.join(name.split())
            if not dm: continue
            dt = datetime.strptime(dm[1], '%d-%m-%Y').date().isoformat()
            tm = clock(tm, ampm)
            note = ''
            if hm and clock(hm[1], hm[2] or '') != tm:
                note = f'Heure du client {tm}; en-tête PDF {clock(hm[1], hm[2] or "")}. À vérifier.'
            records.append(dict(name=name, passport=passport, reference=ref, date=dt, time=tm, visa=visa.strip(), note=note))
    else:
        # VFS Sweden: names may occupy several lines before the reference.
        section = section.split('Catégorie de visa', 1)[-1]
        pattern = r"([A-ZÀ-Ý][A-ZÀ-Ý \-'’\n]+?)\n([A-Z]+\d+/\d+)\s*\n([A-Z0-9]+)\s+(\d{2}-\d{2}-\d{4})\s+(\d{1,2}:\d{2})\s+([^\n]+)"
        for m in re.finditer(pattern, section):
            name, ref, passport, dt, tm, visa = m.groups()
            records.append(dict(name=' '.join(name.split()), reference=ref, passport=passport, date=datetime.strptime(dt, '%d-%m-%Y').date().isoformat(), time=clock(tm), visa=visa.strip(), note=''))
    if not records:
        records = [dict(name='', passport='', reference='', date='', time='', visa='', note='Lecture automatique indisponible. Compléter les champs depuis le PDF.' if text.strip() else 'PDF scanné : compléter les champs manuellement (OCR non inclus).')]
    for r in records:
        r.update(country=country, city=city, review=bool(r['note'] or not country or not city or not r['name'] or not r['date'] or not r['time']), archived=False)
    return records

def duplicate(rows, item):
    for r in rows:
        same = (item.get('reference') and r.get('reference') == item['reference']) or (item.get('passport') and r.get('passport') == item['passport'] and r.get('country') == item['country'])
        if same and r.get('date') == item.get('date') and r.get('time') == item.get('time'):
            return r
    return None

