"""FastAPI / Starlette adapter. FastAPI is imported lazily, only when you build the dependency.

Whole app (middleware; works for any Starlette app)::

    from linearjeph.lof.guards.asgi import LofAsgiMiddleware
    app.add_middleware(LofAsgiMiddleware, guard=guard)

Per route (a dependency; runs the guard when no middleware ran, otherwise only the assess step)::

    from linearjeph.lof.guards.fastapi import lof_dependency
    @app.post("/withdraw", dependencies=[Depends(lof_dependency(guard, assess="withdrawal"))])
    async def withdraw(): ...

    @app.post("/transfer")
    async def transfer(lof=Depends(lof_dependency(guard, assess=build_transfer_event))):
        if lof.review: ...                      # a GuardResult

A blocked request raises ``HTTPException`` with the guard's status and headers (``LOF-Request-Id``, ``Retry-After``, ...).
"""
import asyncio

from .asgi import LofAsgiMiddleware, request_from_scope

__all__ = ["lof_dependency", "LofAsgiMiddleware"]


def lof_dependency(guard, assess=None):
    from fastapi import HTTPException, Request  # lazy: FastAPI is not a dependency of this package

    async def dependency(request: Request):
        prior = request.scope.get("state", {}).get("lof_result") if isinstance(request.scope.get("state"), dict) else None
        body = None
        if prior is None and guard.waf != "off":
            declared = int(request.headers.get("content-length") or 0)
            if 0 < declared <= (guard.max_body_bytes or 0):
                body = await request.body()
        greq = request_from_scope(request.scope, guard, body=body)
        if prior is not None:
            greq.request_id = prior.request_id
        loop = asyncio.get_running_loop()
        result = await loop.run_in_executor(None, lambda: guard.inspect(greq, assess=assess, only_assess=prior is not None))
        if not result.allowed:
            if result.delay:
                await loop.run_in_executor(None, guard.tarpit, result)
            raise HTTPException(status_code=result.status,
                                detail={"error": {"code": result.decision.reason}, "request_id": result.request_id},
                                headers=dict(result.headers))
        request.state.lof = result
        return result

    return dependency
