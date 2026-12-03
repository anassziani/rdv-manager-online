CREATE TABLE IF NOT EXISTS workspace (
    id integer PRIMARY KEY CHECK (id = 1),
    revision bigint NOT NULL DEFAULT 0,
    rows jsonb NOT NULL DEFAULT '[]',
    dossiers jsonb NOT NULL DEFAULT '{}',
    imported boolean NOT NULL DEFAULT false
);
INSERT INTO workspace (id) VALUES (1) ON CONFLICT DO NOTHING;
CREATE TABLE IF NOT EXISTS accounts (
    username text PRIMARY KEY,
    password text NOT NULL,
    role text NOT NULL CHECK (role IN ('ADMIN', 'USER')),
    active boolean NOT NULL DEFAULT true,
    countries text[] NOT NULL DEFAULT '{}',
    edit boolean NOT NULL DEFAULT false,
    upload boolean NOT NULL DEFAULT false,
    generation integer NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS sessions (
    token text PRIMARY KEY,
    username text NOT NULL REFERENCES accounts ON DELETE CASCADE,
    generation integer NOT NULL,
    expires timestamptz NOT NULL,
    seen timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS attempts (
    address text PRIMARY KEY,
    count integer NOT NULL,
    started timestamptz NOT NULL
);
CREATE TABLE IF NOT EXISTS files (
    path text PRIMARY KEY,
    sha256 text NOT NULL
);
CREATE TABLE IF NOT EXISTS audit (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    happened timestamptz NOT NULL DEFAULT now(),
    actor text NOT NULL,
    action text NOT NULL,
    target text NOT NULL
);
