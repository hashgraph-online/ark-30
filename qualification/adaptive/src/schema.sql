-- One row per tenant, domain, network and identity. Pins are independently supplied.
CREATE TABLE IF NOT EXISTS authority (
    scope TEXT PRIMARY KEY, pin BLOB NOT NULL, checkpoint BLOB NOT NULL,
    last_time INTEGER NOT NULL DEFAULT 0, suspended INTEGER NOT NULL DEFAULT 0
) STRICT;
CREATE TABLE IF NOT EXISTS terms (
    scope TEXT NOT NULL REFERENCES authority(scope), effect TEXT NOT NULL,
    invoice TEXT NOT NULL, body BLOB NOT NULL,
    PRIMARY KEY(scope,effect), UNIQUE(scope,invoice)
) STRICT;
-- The immutable decision is also the outbox entry. There is no separate enqueue.
CREATE TABLE IF NOT EXISTS approval (
    scope TEXT NOT NULL, effect TEXT NOT NULL, request TEXT NOT NULL,
    seq INTEGER NOT NULL CHECK(seq>0), receipt BLOB NOT NULL, evidence BLOB NOT NULL,
    PRIMARY KEY(scope,effect), UNIQUE(scope,request), UNIQUE(scope,seq),
    FOREIGN KEY(scope,effect) REFERENCES terms(scope,effect)
) STRICT;
CREATE TABLE IF NOT EXISTS acknowledgement (
    scope TEXT NOT NULL, effect TEXT NOT NULL,
    PRIMARY KEY(scope,effect),
    FOREIGN KEY(scope,effect) REFERENCES approval(scope,effect)
) STRICT;
CREATE TRIGGER IF NOT EXISTS approval_immutable BEFORE UPDATE ON approval
BEGIN SELECT RAISE(ABORT,'immutable approval'); END;
CREATE TRIGGER IF NOT EXISTS approval_retained BEFORE DELETE ON approval
BEGIN SELECT RAISE(ABORT,'retained approval'); END;
CREATE TRIGGER IF NOT EXISTS terms_immutable BEFORE UPDATE ON terms
BEGIN SELECT RAISE(ABORT,'immutable terms'); END;
CREATE TRIGGER IF NOT EXISTS terms_retained BEFORE DELETE ON terms
BEGIN SELECT RAISE(ABORT,'retained terms'); END;
