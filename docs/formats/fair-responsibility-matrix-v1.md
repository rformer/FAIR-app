# fair.responsibility-matrix.v1

The customer responsibility matrix of a FAIR Risk Platform release (F-014-AC-45; design §3.13). `releasegen responsibility-matrix` writes it with each release from the release's OSCAL component definition (`component-definition.json`), the control implementation statements it was built from (`compliance/statements/`, refused unless every file is signed off) and the bundled dependencies' responsibilities (`compliance/dependencies.yaml`). It is published in the GitHub release (listed in the signed `SHA256SUMS`) and in the air-gap package's `compliance/`, as four files with the same content:

| File | Form |
|---|---|
| `responsibility-matrix.json` | This format |
| `responsibility-matrix.csv` | UTF-8 with a BOM; one `control` row per control, then one row per entry; cells a spreadsheet would run as formulas begin with an apostrophe |
| `responsibility-matrix.html` | An accessible page (language, captions, scoped header cells, a skip link) |
| `responsibility-matrix.pdf` | Tagged PDF/UA-1, checked by veraPDF in CI |

The same input gives the same bytes.

## JSON

```json
{
  "format": "fair.responsibility-matrix.v1",
  "release": "1.4.0",
  "generated": "2026-12-01T00:00:00Z",
  "component_definition": {
    "file": "component-definition.json",
    "uuid": "<the component definition document's UUID>",
    "component_uuid": "37bf5fe7-42b0-582b-a343-8c12e1ae7c89",
    "sha256": "<SHA-256 of component-definition.json>"
  },
  "modes": ["saas", "self-hosted", "air-gapped"],
  "controls": [
    {
      "id": "ac-2", "label": "AC-2", "title": "Account Management",
      "responsibility": {"saas": "provider", "self-hosted": "both", "air-gapped": "both"},
      "entries": [
        {"kind": "feature", "source": "F-001", "source_title": "Identity, business units and RBAC",
         "responsibility": {"saas": "provider", "self-hosted": "both", "air-gapped": "both"},
         "customer": "What the customer does."}
      ]
    }
  ],
  "dependencies": [{"id": "postgres", "title": "PostgreSQL (CloudNativePG)", "brought": "What a brought service must meet."}]
}
```

- `generated` is the component definition's `last-modified` (the release commit's time).
- `controls` are in catalog order (family, number, enhancement); `id` is the OSCAL control id, `label` NIST's form, `title` from the pinned NIST SP 800-53 Rev 5 catalog.
- An entry is a feature's statement (`kind` `feature`, `source` the feature) or a bundled dependency's part (`kind` `dependency`, `source` its `deploy/bundled` directory, with `hardening` guidance).
- An entry's `responsibility` per mode is `provider`, `customer`, `both` (a statement's `shared`) or `not_applicable` (a bundled dependency in SaaS). The control's `responsibility` per mode is `provider` or `customer` when every applicable entry says so, `both` otherwise, and `not_applicable` only when no entry applies.
- `customer` is the customer's part, present wherever an entry is not the provider's alone.

The Assessment Results and POA&M exports of an installation reference the component definition this matrix names, by release version, document UUID and SHA-256 (AC-46).
