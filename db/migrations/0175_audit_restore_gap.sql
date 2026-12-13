-- F-014 T-27 (F-014-AC-39; design §3.12, D-OQ15; ADR-011 amendment 1): the
-- audit trail across a restore.
--
-- A restore to an earlier point leaves the trail's head behind checkpoints
-- already copied outside the platform (the write-once copies, the SIEM).
-- The restore (fairctl, as app_migrator, while the installation is
-- 'restoring') declares that loss once through audit.declare_restore_gap:
--
--   * the declaration is the canonical statement of integrity.Gap: the
--     restored head (the last segment number before the open segment, the
--     hash the next checkpoint would have linked to, the chain hash before
--     the open segment, the open segment's restored records with their
--     Merkle root and final chain hash) and the lost range (segments, last
--     record, each lost checkpoint's statement hash);
--   * the lost checkpoints' external copies (statement and signature) are
--     kept with it, so the gap is verifiable on its own;
--   * this function checks all of it against the trail: the head and the
--     open segment as they are, the copies numbered on from the restored
--     head, each linked to the one before, matching the declared digests,
--     covering the restored records and ending at the declared last
--     record. Signatures cannot be checked here: fairctl checks them before
--     declaring, and every verifier checks them again (Go, integrity.VerifyGap);
--   * the head then moves past the lost range (D-OQ15): the next record is
--     lost_seq_to + 1, the next segment lost_segment_to + 1, and both the
--     next record's previous chain hash and the next checkpoint's
--     prev_checkpoint_hash are SHA-256 of the declaration, so the gap is
--     chained into the trail and no sequence or segment number is reused;
--   * audit.restore_gap_declared (high) is submitted in the same
--     transaction, with the declaration's digest.
--
-- audit.restore_gap is append-only like the rest of the trail (PF012).
-- audit.checkpoint_state now continues from the latest checkpoint or gap
-- (audit.link_point); audit.segment_leaves serves a gap's restored records
-- (their checkpoint was lost) for exports; audit.verify_gaps gives the
-- verifier the gaps. PF014 (a checkpoint that does not match the trail)
-- also covers a declaration that does not; its hint names the rule.

CREATE TABLE audit.restore_gap (
  restore_id            uuid        PRIMARY KEY,
  restored_segment      bigint      NOT NULL CHECK (restored_segment >= 0),
  restored_seq_from     bigint      NOT NULL CHECK (restored_seq_from > 0),
  restored_seq_to       bigint      NOT NULL CHECK (restored_seq_to >= restored_seq_from - 1),
  restored_chain        bytea       NOT NULL CHECK (length(restored_chain) = 32),
  lost_segment_from     bigint      NOT NULL CHECK (lost_segment_from = restored_segment + 1),
  lost_segment_to       bigint      NOT NULL CHECK (lost_segment_to >= lost_segment_from),
  lost_seq_to           bigint      NOT NULL CHECK (lost_seq_to >= restored_seq_to),
  lost_checkpoints      bytea[]     NOT NULL CHECK (cardinality(lost_checkpoints) = lost_segment_to - lost_segment_from + 1),
  copy_statements       bytea[]     NOT NULL CHECK (cardinality(copy_statements) = cardinality(lost_checkpoints)),
  copy_signatures       bytea[]     NOT NULL CHECK (cardinality(copy_signatures) = cardinality(lost_checkpoints)),
  declaration           bytea       NOT NULL,
  digest                bytea       NOT NULL UNIQUE CHECK (length(digest) = 32),
  operator              text        NOT NULL CHECK (btrim(operator) <> ''),
  declared_at           timestamptz NOT NULL
);
CREATE UNIQUE INDEX restore_gap_lost_segment ON audit.restore_gap (lost_segment_from);
REVOKE ALL ON audit.restore_gap FROM PUBLIC;
ALTER TABLE audit.restore_gap ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit.restore_gap FORCE ROW LEVEL SECURITY;
CREATE POLICY definer_only ON audit.restore_gap TO audit_definer USING (true) WITH CHECK (true);
GRANT SELECT, INSERT ON audit.restore_gap TO audit_definer;
CREATE TRIGGER restore_gap_append_only BEFORE UPDATE OR DELETE ON audit.restore_gap
  FOR EACH ROW EXECUTE FUNCTION audit.refuse_change();
CREATE TRIGGER restore_gap_no_truncate BEFORE TRUNCATE ON audit.restore_gap
  FOR EACH STATEMENT EXECUTE FUNCTION audit.refuse_change();

-- The declaration is made during a restore only.
SET ROLE install_definer;
GRANT EXECUTE ON FUNCTION install.state() TO audit_definer;
RESET ROLE;
SET LOCAL ROLE fair_owner;
GRANT USAGE ON SCHEMA install TO audit_definer;

SET ROLE audit_definer;

-- Where the trail continues: the latest checkpoint or declared gap (the
-- higher segment number), as the last segment number used, the hash the
-- next checkpoint links to, the chain hash before the open segment's first
-- record, and the last record before it. The genesis before anything.
CREATE FUNCTION audit.link_point(OUT segment bigint, OUT link bytea, OUT prev_chain bytea, OUT seq_to bigint)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  c audit.checkpoint;
  g audit.restore_gap;
  h audit.head;
BEGIN
  SELECT * INTO c FROM audit.checkpoint k ORDER BY k.segment DESC LIMIT 1;
  SELECT * INTO g FROM audit.restore_gap x ORDER BY x.lost_segment_to DESC LIMIT 1;
  IF g.restore_id IS NOT NULL AND g.lost_segment_to > coalesce(c.segment, 0) THEN
    segment := g.lost_segment_to;
    link := g.digest;
    prev_chain := g.digest;
    seq_to := g.lost_seq_to;
  ELSIF c.segment IS NOT NULL THEN
    segment := c.segment;
    link := sha256(c.statement);
    prev_chain := c.chain_hash;
    seq_to := c.seq_to;
  ELSE
    SELECT * INTO h FROM audit.head;
    segment := 0;
    link := sha256(convert_to('fair-audit-v1' || h.instance, 'UTF8'));
    prev_chain := link;
    seq_to := 0;
  END IF;
END $$;

-- As 0072, continuing from the latest checkpoint or gap.
CREATE OR REPLACE FUNCTION audit.checkpoint_state(OUT instance text, OUT segment bigint, OUT seq_from bigint, OUT seq_to bigint,
  OUT chain_hash bytea, OUT prev_checkpoint_hash bytea, OUT leaves bytea[])
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  h  audit.head;
  lp record;
BEGIN
  PERFORM audit.sequence_head(); -- creates the head on first use
  SELECT * INTO h FROM audit.head FOR UPDATE;
  SELECT * INTO lp FROM audit.link_point();
  instance := h.instance;
  segment := h.open_segment;
  seq_from := lp.seq_to + 1;
  seq_to := h.seq;
  chain_hash := h.chain_hash;
  prev_checkpoint_hash := lp.link;
  leaves := ARRAY(SELECT r.leaf_hash FROM audit.record r WHERE r.segment = h.open_segment ORDER BY r.seq);
END $$;

-- What a restore declares from: the instance, the link point, the open
-- segment's restored records (their range, leaves and final chain hash).
CREATE FUNCTION audit.restore_gap_state(OUT instance text, OUT restored_segment bigint, OUT restored_link bytea,
  OUT restored_prev_chain bytea, OUT restored_seq_from bigint, OUT restored_seq_to bigint, OUT restored_chain bytea,
  OUT open_segment bigint, OUT leaves bytea[])
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  h  audit.head;
  lp record;
BEGIN
  SELECT * INTO h FROM audit.head;
  IF NOT FOUND THEN
    RETURN; -- nothing recorded: nothing to declare
  END IF;
  SELECT * INTO lp FROM audit.link_point();
  instance := h.instance;
  restored_segment := lp.segment;
  restored_link := lp.link;
  restored_prev_chain := lp.prev_chain;
  restored_seq_from := lp.seq_to + 1;
  restored_seq_to := h.seq;
  restored_chain := h.chain_hash;
  open_segment := h.open_segment;
  leaves := ARRAY(SELECT r.leaf_hash FROM audit.record r WHERE r.segment = h.open_segment ORDER BY r.seq);
END $$;

CREATE FUNCTION audit.declare_restore_gap(of_restore uuid, declaration bytea, statements bytea[], signatures bytea[], operator text)
RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  h       audit.head;
  lp      record;
  j       jsonb;
  s       jsonb;
  n       integer;
  i       integer;
  leaves  bytea[];
  link    bytea;
  nxt     bigint;
  hashes  bytea[] := '{}';
  d       bytea;
  bad     text;
BEGIN
  IF btrim(coalesce(operator, '')) = '' THEN
    RAISE EXCEPTION 'audit.declare_restore_gap: the restore''s operator is required' USING ERRCODE = 'PF014', HINT = 'operator';
  END IF;
  IF install.state() IS DISTINCT FROM 'restoring' THEN
    RAISE EXCEPTION 'audit.declare_restore_gap: a gap is declared only while the installation is restoring' USING ERRCODE = 'PF014', HINT = 'not_restoring';
  END IF;
  SELECT * INTO h FROM audit.head FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'audit.declare_restore_gap: the trail has no head' USING ERRCODE = 'PF014', HINT = 'no_trail';
  END IF;
  SELECT * INTO lp FROM audit.link_point();
  BEGIN
    j := convert_from(declaration, 'UTF8')::jsonb;
  EXCEPTION WHEN OTHERS THEN
    RAISE EXCEPTION 'audit.declare_restore_gap: the declaration is not JSON' USING ERRCODE = 'PF014', HINT = 'declaration';
  END;
  n := coalesce(cardinality(statements), 0);
  leaves := ARRAY(SELECT r.leaf_hash FROM audit.record r WHERE r.segment = h.open_segment ORDER BY r.seq);
  -- The declaration against the trail as it is (IS DISTINCT FROM: a missing
  -- field fails, never passes as NULL).
  bad := CASE
    WHEN jsonb_typeof(j) IS DISTINCT FROM 'object' OR (j->>'v') IS DISTINCT FROM '1' OR (j->>'kind') IS DISTINCT FROM 'restore_gap' THEN 'declaration'
    WHEN (j->>'instance') IS DISTINCT FROM h.instance OR (j->>'restore_id') IS DISTINCT FROM of_restore::text THEN 'identity'
    WHEN h.open_segment IS DISTINCT FROM lp.segment + 1 OR (j->>'restored_segment') IS DISTINCT FROM lp.segment::text
      OR (j->>'restored_link') IS DISTINCT FROM encode(lp.link, 'hex')
      OR (j->>'restored_prev_chain') IS DISTINCT FROM encode(lp.prev_chain, 'hex') THEN 'restored_head'
    WHEN (j->>'restored_seq_from') IS DISTINCT FROM (lp.seq_to + 1)::text OR (j->>'restored_seq_to') IS DISTINCT FROM h.seq::text
      OR cardinality(leaves) IS DISTINCT FROM (h.seq - lp.seq_to)::integer
      OR (j->>'restored_chain') IS DISTINCT FROM encode(h.chain_hash, 'hex')
      OR (j->>'restored_merkle_root') IS DISTINCT FROM encode(audit.merkle_root(leaves), 'hex') THEN 'restored_records'
    WHEN (j->>'lost_segment_from') IS DISTINCT FROM (lp.segment + 1)::text OR NOT pg_input_is_valid(coalesce(j->>'lost_segment_to', ''), 'bigint')
      OR NOT pg_input_is_valid(coalesce(j->>'lost_seq_to', ''), 'bigint') OR jsonb_typeof(j->'lost_checkpoints') IS DISTINCT FROM 'array' THEN 'lost_range'
    WHEN n = 0 OR coalesce(cardinality(signatures), 0) <> n OR jsonb_array_length(j->'lost_checkpoints') <> n
      OR (j->>'lost_segment_to')::bigint IS DISTINCT FROM lp.segment + n THEN 'copies'
    WHEN NOT pg_input_is_valid(coalesce(j->>'declared_at', ''), 'timestamptz')
      OR abs(extract(epoch FROM (j->>'declared_at')::timestamptz - clock_timestamp())) > 300 THEN 'declared_at'
  END;
  IF bad IS NOT NULL THEN
    RAISE EXCEPTION 'audit.declare_restore_gap: the declaration does not match the trail (%)', bad USING ERRCODE = 'PF014', HINT = bad;
  END IF;
  -- The copies: numbered on from the restored head, each linked to the one
  -- before, matching the declared digests, covering the restored records.
  link := lp.link;
  nxt := lp.seq_to + 1;
  FOR i IN 1 .. n LOOP
    BEGIN
      s := convert_from(statements[i], 'UTF8')::jsonb;
    EXCEPTION WHEN OTHERS THEN
      s := NULL;
    END;
    IF jsonb_typeof(s) IS DISTINCT FROM 'object' OR (s->>'v') IS DISTINCT FROM '1' OR (s->>'instance') IS DISTINCT FROM h.instance
       OR (s->>'segment') IS DISTINCT FROM (lp.segment + i)::text OR (s->>'seq_from') IS DISTINCT FROM nxt::text
       OR (s->>'prev_checkpoint_hash') IS DISTINCT FROM encode(link, 'hex')
       OR NOT pg_input_is_valid(coalesce(s->>'seq_to', ''), 'bigint') OR (s->>'seq_to')::bigint < nxt - 1
       OR (i = 1 AND (s->>'seq_to')::bigint < h.seq)
       OR (j->'lost_checkpoints'->>(i - 1)) IS DISTINCT FROM encode(sha256(statements[i]), 'hex')
       OR signatures[i] IS NULL OR length(signatures[i]) < 8 THEN
      RAISE EXCEPTION 'audit.declare_restore_gap: lost checkpoint copy % does not chain from the restored head or match the declaration', lp.segment + i
        USING ERRCODE = 'PF014', HINT = 'copies';
    END IF;
    link := sha256(statements[i]);
    hashes := hashes || link;
    nxt := (s->>'seq_to')::bigint + 1;
  END LOOP;
  IF (j->>'lost_seq_to')::bigint IS DISTINCT FROM nxt - 1 THEN
    RAISE EXCEPTION 'audit.declare_restore_gap: the lost checkpoints end at record %, the declaration says %', nxt - 1, j->>'lost_seq_to'
      USING ERRCODE = 'PF014', HINT = 'lost_range';
  END IF;
  IF EXISTS (SELECT 1 FROM audit.restore_gap x WHERE x.restore_id = of_restore) THEN
    RAISE EXCEPTION 'audit.declare_restore_gap: restore % already declared a gap', of_restore USING ERRCODE = 'PF014', HINT = 'declared';
  END IF;

  d := sha256(declaration);
  INSERT INTO audit.restore_gap (restore_id, restored_segment, restored_seq_from, restored_seq_to, restored_chain, lost_segment_from,
    lost_segment_to, lost_seq_to, lost_checkpoints, copy_statements, copy_signatures, declaration, digest, operator, declared_at)
  VALUES (of_restore, lp.segment, lp.seq_to + 1, h.seq, h.chain_hash, lp.segment + 1, lp.segment + n, nxt - 1, hashes,
    statements, signatures, declaration, d, btrim(operator), (j->>'declared_at')::timestamptz);
  -- Numbering resumes after the lost range, chained through the gap.
  UPDATE audit.head SET seq = nxt - 1, chain_hash = d, open_segment = lp.segment + n + 1, segment_opened_at = clock_timestamp();
  PERFORM audit.submit(jsonb_build_object('type', 'audit.restore_gap_declared', 'severity', 'high',
    'actor', 'operator:' || btrim(operator), 'target', 'audit-trail', 'attributes', jsonb_build_object(
      'restore_id', of_restore::text, 'digest', encode(d, 'hex'),
      'restored_segment', lp.segment::text, 'restored_seq', h.seq::text,
      'lost_segment_from', (lp.segment + 1)::text, 'lost_segment_to', (lp.segment + n)::text, 'lost_seq_to', (nxt - 1)::text)));
  RETURN lp.segment + n + 1;
END $$;

-- The gaps, for the verifier and exports, in trail order.
CREATE FUNCTION audit.verify_gaps()
RETURNS TABLE (restore_id uuid, restored_segment bigint, lost_segment_from bigint, lost_segment_to bigint, restored_seq_to bigint,
  lost_seq_to bigint, declaration bytea, statements bytea[], signatures bytea[])
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT g.restore_id, g.restored_segment, g.lost_segment_from, g.lost_segment_to, g.restored_seq_to, g.lost_seq_to,
         g.declaration, g.copy_statements, g.copy_signatures
  FROM audit.restore_gap g ORDER BY g.lost_segment_from;
$$;

-- As 0078, and a gap's restored records (their checkpoint was lost) are
-- served under the gap's restored segment.
CREATE OR REPLACE FUNCTION audit.segment_leaves(of_segment bigint, OUT seq_from bigint, OUT leaves bytea[])
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  c audit.checkpoint;
  g audit.restore_gap;
BEGIN
  SELECT * INTO c FROM audit.checkpoint k WHERE k.segment = of_segment;
  IF FOUND THEN
    seq_from := c.seq_from;
    leaves := ARRAY(SELECT r.leaf_hash FROM audit.record r WHERE r.seq BETWEEN c.seq_from AND c.seq_to ORDER BY r.seq);
    RETURN;
  END IF;
  SELECT * INTO g FROM audit.restore_gap x WHERE x.lost_segment_from = of_segment;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'audit: segment % is not closed', of_segment USING ERRCODE = 'PF003';
  END IF;
  seq_from := g.restored_seq_from;
  leaves := ARRAY(SELECT r.leaf_hash FROM audit.record r WHERE r.seq BETWEEN g.restored_seq_from AND g.restored_seq_to ORDER BY r.seq);
END $$;

REVOKE ALL ON FUNCTION audit.link_point(), audit.restore_gap_state(), audit.declare_restore_gap(uuid, bytea, bytea[], bytea[], text),
  audit.verify_gaps() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION audit.restore_gap_state(), audit.declare_restore_gap(uuid, bytea, bytea[], bytea[], text), audit.verify_keys()
  TO app_migrator;
GRANT EXECUTE ON FUNCTION audit.verify_gaps() TO app_audit;
RESET ROLE;
SET LOCAL ROLE fair_owner;
GRANT USAGE ON SCHEMA audit TO app_migrator;
