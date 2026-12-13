CREATE TABLE fleet (
    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
    inventory TEXT NOT NULL CHECK(json_valid(inventory))
);
CREATE TABLE cells (
    id TEXT PRIMARY KEY NOT NULL,
    request_key TEXT NOT NULL UNIQUE,
    record TEXT NOT NULL CHECK(json_valid(record) AND json_extract(record,'$.id')=id)
);
-- Local simulation only. A real agent must inventory the host independently.
CREATE TABLE offline (host TEXT PRIMARY KEY NOT NULL);
CREATE TABLE objects (
    cell_id TEXT NOT NULL REFERENCES cells(id),
    kind TEXT NOT NULL,
    PRIMARY KEY(cell_id, kind)
);
