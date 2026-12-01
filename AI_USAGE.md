# AI usage record (required by the CA3 brief)

Keep adding a row for every AI-assisted step through v0 → v1 → v2.

| Date | Tool / model | Purpose | Representative prompt | Output / affected files & commits | What we independently checked |
|---|---|---|---|---|---|
| 2026-12-01 | Claude Opus 5.5 (Anthropic, claude.ai) | Generate v0 baseline app | "Refer to the brief … focus on the project in increments, starting with v0. A simple online clothing store that will be testable: login system, database, credit card storage in a My Account section. Use suitable coding languages. I will be using Visual Studio Code. Deliverables: functioning clothing website with a database, MySQL or equivalent." | Whole v0 codebase: `app.py`, `db.py`, `schema.sql`, `templates/`, `static/`, `tests/`, `README.md` (commit tagged `v0`) | _To complete by the group:_ e.g. ran app locally in VS Code; ran `pytest` (record pass count); clicked through customer + admin flows; reviewed the "Known gaps" list in README against the code |

## Notes
- The "Known gaps in v0" table in `README.md` is an AI-generated claim list. Treat each item as
  unverified until you have reproduced it yourselves (screenshot/HTTP request as evidence).
- Do not paste real personal or card data into AI tools; all data in this project is synthetic.
