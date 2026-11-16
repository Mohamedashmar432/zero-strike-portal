"""Static classification of every API route's access guard, shared by the viewer/auditor tests and used
to produce the table in docs/ROLES_AND_ACCESS.md. A route's guard is found by reading its handler source
(and the module-level helpers it calls, transitively), so a new route with no recognisable guard shows up as
"UNCLASSIFIED" and fails test_every_mutating_route_has_an_access_decision."""

import inspect
import re

from fastapi.routing import APIRoute

SCOPED_PARAMS = (
    "project_id", "scan_id", "finding_id", "proposal_id", "vulnerability_id", "audit_id", "key_id", "repo_id",
    "batch_id", "member_id", "job_id",
)
GUARDS = [
    ("owner_or_admin", re.compile(r"require_owner_or_admin\(")),
    ("member", re.compile(r"require_member\(")),
    ("member_or_auditor", re.compile(r"require_member_or_auditor\(")),
]
DEP_GUARDS = {"require_admin": "admin", "require_auditor_or_admin": "auditor_or_admin",
              "get_api_key_context": "api_key"}


def iter_api_routes(routes):
    """Every APIRoute, including those behind include_router (FastAPI >= 0.13x wraps them lazily in an
    `_IncludedRouter` whose `original_router` holds the real routes)."""
    for r in routes:
        if isinstance(r, APIRoute):
            yield r
        elif hasattr(r, "original_router"):
            yield from iter_api_routes(r.original_router.routes)
        elif hasattr(r, "routes"):
            yield from iter_api_routes(r.routes)


def _dep_names(route: APIRoute) -> set[str]:
    out: set[str] = set()
    stack = list(route.dependant.dependencies)
    while stack:
        d = stack.pop()
        out.add(getattr(d.call, "__name__", ""))
        stack.extend(d.dependencies)
    return out


def _source(fn, seen: set[str] | None = None) -> str:
    seen = seen if seen is not None else set()
    try:
        src = inspect.getsource(fn)
    except (OSError, TypeError):
        return ""
    glb = getattr(fn, "__globals__", {})
    for name in fn.__code__.co_names:
        helper = glb.get(name)
        key = f"{getattr(helper, '__module__', '')}.{name}"
        if inspect.isfunction(helper) and helper.__module__ == fn.__module__ and key not in seen:
            seen.add(key)
            src += _source(helper, seen)
    return src


def classify(route: APIRoute) -> str:
    deps = _dep_names(route)
    for dep, label in DEP_GUARDS.items():
        if dep in deps:
            return label
    src = _source(route.endpoint)
    found = [label for label, rx in GUARDS if rx.search(src)]
    if "owner_or_admin" in found:
        return "owner_or_admin" if "member" not in found else "member+owner_or_admin"
    if "member_or_auditor" in found:
        return "member_or_auditor"
    if "member" in found:
        # allow_viewer=False anywhere in the handler path means viewers are refused even on a GET.
        return "member_no_viewer" if "allow_viewer=False" in src else "member"
    return "UNCLASSIFIED"


def is_scoped(route: APIRoute) -> bool:
    return any("{" + p + "}" in route.path for p in SCOPED_PARAMS) or "project_id" in {
        p.name for p in route.dependant.query_params
    }


def viewer_allowed(label: str, method: str) -> bool:
    if label in ("owner_or_admin", "member+owner_or_admin", "admin", "member_no_viewer"):
        return False
    return method in ("GET", "HEAD")
