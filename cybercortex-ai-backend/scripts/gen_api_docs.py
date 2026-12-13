"""Regenerate docs/API.md from the FastAPI OpenAPI schema: .venv/bin/python scripts/gen_api_docs.py"""
from pathlib import Path

from app.api.main import app

ROOT = Path(__file__).resolve().parents[1]


def main() -> None:
    spec = app.openapi()
    groups: dict[str, list[tuple[str, str, str, str, str]]] = {}
    for path, ops in spec["paths"].items():
        for method, op in ops.items():
            tag = (op.get("tags") or ["other"])[0]
            params = ", ".join(f"`{p['name']}`" + ("" if p.get("required") else "?") for p in op.get("parameters", []) if p["in"] == "query")
            content = op.get("requestBody", {}).get("content", {})
            body = ""
            if "multipart/form-data" in content:
                body = "multipart form"
            elif "application/json" in content:
                body = content["application/json"]["schema"].get("$ref", "").split("/")[-1] or "JSON"
            doc = (op.get("description") or "").strip().split("\n")[0]
            groups.setdefault(tag, []).append((method.upper(), path, params, body, doc))
    out = ["# API reference", "",
           "Base URL `http://127.0.0.1:8000`. Interactive docs (Swagger UI) at `/docs`, OpenAPI JSON at `/openapi.json`.",
           "This file is generated from the OpenAPI schema (`.venv/bin/python scripts/gen_api_docs.py`); `?` marks an optional query parameter.",
           "Most read endpoints take an optional `dataset_id`; when omitted, the active dataset is used.", ""]
    for tag in sorted(groups):
        out += [f"## {tag}", "", "| Method | Path | Query | Body | Notes |", "|---|---|---|---|---|"]
        out += [f"| {m} | `{p}` | {q} | {b} | {d} |" for m, p, q, b, d in groups[tag]]
        out.append("")
    out += ["## Request bodies", ""]
    for name, sch in sorted(spec.get("components", {}).get("schemas", {}).items()):
        if name in ("HTTPValidationError", "ValidationError") or "properties" not in sch:
            continue
        req = set(sch.get("required", []))
        out.append(f"- **{name}**: " + ", ".join(f"`{k}`" + ("" if k in req else "?") for k in sch["properties"]))
    out += ["", "## Errors", "",
            "Errors return `{\"detail\": ...}`: 400 invalid input (e.g. a bad column mapping or unknown mode), 404 unknown dataset / incident / event / report,",
            "409 conflicting state, 413 upload larger than `CC_MAX_UPLOAD_MB`, 422 request validation."]
    (ROOT / "docs" / "API.md").write_text("\n".join(out) + "\n")


if __name__ == "__main__":
    main()
