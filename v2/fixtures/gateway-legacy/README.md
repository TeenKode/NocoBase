# Gateway compatibility snapshots

These are exact normal gateway configurations from the current generator, with
only the configuration and runtime directories replaced by placeholders. They
cover TLS administration on/off, update diagnostics on/off, and optional log
routing. Tests use them as fixed inputs for strict parsing, TLS rotation,
rollback and maintenance rendering. Deliberate generator changes must preserve
these snapshots unless an explicitly reviewed compatibility migration replaces
them; do not regenerate them simply to make a failing test pass. These files
are test fixtures, not installation templates.
