"""OpenAPI generation: app routes plus every contract model, so the schema is complete early."""

from typing import Any

from fastapi import FastAPI
from fastapi.openapi.utils import get_openapi
from pydantic import BaseModel
from pydantic.json_schema import models_json_schema

from fraudweave.api.errors import ErrorResponse
from fraudweave.common import contracts

SCHEMA_REF_TEMPLATE = "#/components/schemas/{model}"


def _contract_models() -> list[type[BaseModel]]:
    return [
        obj
        for obj in vars(contracts).values()
        if isinstance(obj, type)
        and issubclass(obj, BaseModel)
        and obj not in (contracts.RequestModel, contracts.ResponseModel)
        and obj.__module__ == contracts.__name__
    ]


def build_openapi(app: FastAPI) -> dict[str, Any]:
    """Build the schema once and cache it on the app; models not yet used by a route are added."""
    if app.openapi_schema is None:
        schema = get_openapi(title=app.title, version=app.version, routes=app.routes)
        models = [*_contract_models(), ErrorResponse]
        _, defs = models_json_schema(
            [(m, "validation") for m in models], ref_template=SCHEMA_REF_TEMPLATE
        )
        components = schema.setdefault("components", {}).setdefault("schemas", {})
        for name, definition in defs.get("$defs", {}).items():
            components.setdefault(name, definition)
        app.openapi_schema = schema
    return app.openapi_schema
