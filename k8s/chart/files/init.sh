#!/bin/sh
# Runs once, when the database is first created.
set -eu
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
  -v portal_pw="$PORTAL_DB_PASSWORD" -v audit_pw="$AUDIT_DB_PASSWORD" -v vault_pw="$VAULT_DB_PASSWORD" <<'SQL'
CREATE TABLE records (
  id serial PRIMARY KEY, student_username text NOT NULL, student_name text NOT NULL,
  course text NOT NULL, grade text NOT NULL, remarks_enc text,
  updated_at timestamptz NOT NULL DEFAULT now());
CREATE TABLE record_history (
  id bigserial PRIMARY KEY, record_id int NOT NULL REFERENCES records(id), changed_by text NOT NULL,
  old_grade text NOT NULL, new_grade text NOT NULL, at timestamptz NOT NULL DEFAULT now());
CREATE TABLE audit_log (
  id bigserial PRIMARY KEY, event_id text UNIQUE NOT NULL, at timestamptz NOT NULL, event_type text NOT NULL,
  username text NOT NULL, source_ip text NOT NULL, outcome text NOT NULL, detail text NOT NULL,
  severity text NOT NULL, reason text NOT NULL, score double precision NOT NULL,
  raw text NOT NULL, prev_hash text NOT NULL, hash text NOT NULL);

INSERT INTO records (student_username, student_name, course, grade) VALUES
  ('student1','Student One','CYC386 Secure Software Design','B+'),
  ('student1','Student One','CSC303 Mobile App Development','A-'),
  ('student2','Student Two','CYC386 Secure Software Design','B'),
  ('student2','Student Two','CSC325 Cloud Computing','A');

-- Least privilege: the portal cannot delete anything and cannot write the audit log.
-- The audit service cannot change or delete its own rows and cannot see grades.
CREATE ROLE portal_rw NOLOGIN;
GRANT SELECT, UPDATE (grade, remarks_enc, updated_at) ON records TO portal_rw;
GRANT INSERT ON record_history TO portal_rw;
GRANT USAGE ON SEQUENCE record_history_id_seq TO portal_rw;
GRANT SELECT ON audit_log TO portal_rw;
CREATE ROLE portal_app LOGIN PASSWORD :'portal_pw' IN ROLE portal_rw;

CREATE ROLE audit_writer LOGIN PASSWORD :'audit_pw';
GRANT SELECT, INSERT ON audit_log TO audit_writer;
GRANT USAGE ON SEQUENCE audit_log_id_seq TO audit_writer;

-- Vault uses this account to create short-lived portal users.
CREATE ROLE vault_admin LOGIN CREATEROLE PASSWORD :'vault_pw';
GRANT portal_rw TO vault_admin WITH ADMIN OPTION;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
SQL
