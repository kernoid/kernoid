-- SPDX-License-Identifier: AGPL-3.0-or-later
-- The relay (KPR 0012, 14) and a server as a node of spaces (KPR 0012, 15).

-- The relay -----------------------------------------------------------------------------------------------------------

-- End-to-end encrypted spaces of kernoid and of the programs built on it. The relay keeps a space's roster, its streams
-- and requests to join; it checks signatures, tokens and the rules of the roster, never content, and never sees a key.
CREATE TABLE relay_spaces (
    space      text        PRIMARY KEY CHECK (length(space) BETWEEN 1 AND 64),
    -- The program whose space it is: the scheme of its signed requests (`kernoid`, `aktujo` …).
    domain     text        NOT NULL CHECK (length(domain) BETWEEN 1 AND 32),
    -- Whose it is: the tenant of the account that founded it, or the tenant an open relay keeps spaces for
    -- (`relay.tenant`) – its storage holds the space's large originals.
    tenant_id  uuid        NOT NULL REFERENCES tenants (id),
    account_id uuid        REFERENCES accounts (id) ON DELETE SET NULL,
    bytes      bigint      NOT NULL DEFAULT 0,
    created_at timestamptz NOT NULL DEFAULT now(),
    written_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX relay_spaces_by_tenant ON relay_spaces (tenant_id);

-- The identities of spaces that were removed, and nothing else of them: devices that still ask are told so, and nobody
-- founds one of them again.
CREATE TABLE relay_removed_spaces (
    space      text        PRIMARY KEY CHECK (length(space) BETWEEN 1 AND 64),
    removed_at timestamptz NOT NULL DEFAULT now()
);

-- Requests to join a space, until they are answered.
CREATE TABLE relay_requests (
    space       text        NOT NULL REFERENCES relay_spaces (space) ON DELETE CASCADE,
    member      text        NOT NULL CHECK (length(member) BETWEEN 1 AND 128),
    canonical   bytea       NOT NULL CHECK (length(canonical) <= 65536),
    received_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (space, member)
);

-- The roster (KPR 0012, 6): who is in the space, as an ordered chain of signed records.
CREATE TABLE relay_roster (
    space     text   NOT NULL REFERENCES relay_spaces (space) ON DELETE CASCADE,
    seq       bigint NOT NULL CHECK (seq >= 0),
    canonical bytea  NOT NULL CHECK (length(canonical) <= 4194304),
    PRIMARY KEY (space, seq)
);

CREATE TABLE relay_streams (
    space      text        NOT NULL REFERENCES relay_spaces (space) ON DELETE CASCADE,
    stream     text        NOT NULL CHECK (length(stream) = 28),
    -- A person's stream: devices with `write` append links sealed to the person without its write token.
    inbox      boolean     NOT NULL DEFAULT false,
    -- What its records and originals take together.
    bytes      bigint      NOT NULL DEFAULT 0,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (space, stream)
);

-- The hashes of each generation's read and write token (KPR 0012, 4).
CREATE TABLE relay_stream_tokens (
    space      text    NOT NULL,
    stream     text    NOT NULL,
    generation integer NOT NULL CHECK (generation >= 0),
    read_hash  bytea   NOT NULL CHECK (length(read_hash) = 32),
    write_hash bytea   NOT NULL CHECK (length(write_hash) = 32),
    PRIMARY KEY (space, stream, generation),
    FOREIGN KEY (space, stream) REFERENCES relay_streams (space, stream) ON DELETE CASCADE
);

-- The records of a stream in the relay's order.
CREATE TABLE relay_stream_records (
    space      text    NOT NULL,
    stream     text    NOT NULL,
    position   bigint  NOT NULL CHECK (position > 0),
    id         text    NOT NULL CHECK (length(id) BETWEEN 1 AND 128),
    generation integer NOT NULL CHECK (generation >= 0),
    kind       text    NOT NULL CHECK (kind IN ('event', 'generation', 'link', 'sealed')),
    canonical  bytea   NOT NULL CHECK (length(canonical) <= 2097152),
    PRIMARY KEY (space, stream, position),
    UNIQUE (space, stream, id),
    FOREIGN KEY (space, stream) REFERENCES relay_streams (space, stream) ON DELETE CASCADE
);

-- The originals of a stream: here, or in object storage at `blob` when larger than 64 KiB.
CREATE TABLE relay_stream_originals (
    space   text   NOT NULL,
    stream  text   NOT NULL,
    hash    text   NOT NULL CHECK (length(hash) = 71),
    content bytea  CHECK (length(content) <= 65536),
    blob    text   CHECK (length(blob) <= 512),
    size    bigint NOT NULL CHECK (size >= 0),
    PRIMARY KEY (space, stream, hash),
    CHECK ((content IS NULL) <> (blob IS NULL)),
    FOREIGN KEY (space, stream) REFERENCES relay_streams (space, stream) ON DELETE CASCADE
);

-- Spaces whose vault was destroyed (KPR 0006, 10), until the worker removed them from the relay.
CREATE TABLE relay_space_removals (
    space text        PRIMARY KEY CHECK (length(space) BETWEEN 1 AND 64),
    since timestamptz NOT NULL DEFAULT now()
);

-- Nodes ---------------------------------------------------------------------------------------------------------------

-- What a device keeps in SQLite (kernoid-spaces' store), a server keeps here (kernoid-relay's feature `node`). `node`
-- names the node, so that one database holds several – a program's organisations, say. What only the node may read –
-- the state of a space with the node's seed, the keys of streams and the events read from them – is sealed under the
-- node's key, bound to its node, space, stream and kind; the roster and the records are as public as at the relay.
CREATE TABLE node_spaces (
    node  text  NOT NULL CHECK (length(node) BETWEEN 1 AND 128),
    space text  NOT NULL CHECK (length(space) BETWEEN 1 AND 64),
    state bytea NOT NULL,
    PRIMARY KEY (node, space)
);

CREATE TABLE node_roster (
    node      text   NOT NULL,
    space     text   NOT NULL,
    seq       bigint NOT NULL CHECK (seq >= 0),
    canonical bytea  NOT NULL,
    PRIMARY KEY (node, space, seq)
);

CREATE TABLE node_streams (
    node     text    NOT NULL,
    space    text    NOT NULL,
    stream   text    NOT NULL,
    position bigint  NOT NULL DEFAULT 0,
    due      boolean NOT NULL DEFAULT false,
    inbox    boolean NOT NULL DEFAULT false,
    -- The node was asked to purge it and the purge waits to be sent: hidden, but its keys are followed until then
    -- (KPR 0012, 11).
    purging  boolean NOT NULL DEFAULT false,
    PRIMARY KEY (node, space, stream)
);

CREATE TABLE node_stream_keys (
    node       text   NOT NULL,
    space      text   NOT NULL,
    stream     text   NOT NULL,
    generation bigint NOT NULL CHECK (generation BETWEEN 0 AND 4294967295),
    key        bytea  NOT NULL,
    PRIMARY KEY (node, space, stream, generation)
);

CREATE TABLE node_stream_parents (
    node   text NOT NULL,
    space  text NOT NULL,
    stream text NOT NULL,
    kind   text NOT NULL CHECK (kind IN ('stream', 'person')),
    parent text NOT NULL,
    PRIMARY KEY (node, space, stream, kind, parent)
);
CREATE INDEX node_stream_parents_children ON node_stream_parents (node, space, kind, parent);

CREATE TABLE node_stream_records (
    node      text   NOT NULL,
    space     text   NOT NULL,
    stream    text   NOT NULL,
    position  bigint NOT NULL,
    canonical bytea  NOT NULL,
    PRIMARY KEY (node, space, stream, position)
);

CREATE TABLE node_stream_events (
    node      text  NOT NULL,
    space     text  NOT NULL,
    stream    text  NOT NULL,
    hash      text  NOT NULL,
    canonical bytea NOT NULL,
    PRIMARY KEY (node, space, stream, hash)
);

-- What a node wrote waits here until it is sent (KPR 0012, 11) – in order, sealed under the node's key (bound to node,
-- space and place), sealed for the relay only when it is sent. `record` is the record made for an entry at the last
-- attempt, sent again as it is after a break (as public as at the relay).
CREATE TABLE node_outbox (
    node    text   NOT NULL,
    space   text   NOT NULL,
    seq     bigint NOT NULL,
    stream  text   NOT NULL,
    kind    text   NOT NULL CHECK (kind IN ('stream', 'event', 'link', 'original', 'purge')),
    payload bytea  NOT NULL,
    record  bytea,
    PRIMARY KEY (node, space, seq)
);
