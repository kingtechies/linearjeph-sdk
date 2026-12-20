"""Framework guards (contract F, J, O): one framework-neutral core and thin adapters. No hard dependencies.

    from linearjeph.lof.guards import LofGuard, LofWsgiMiddleware, LofAsgiMiddleware
    from linearjeph.lof.guards.django import LofMiddleware, lof_protect      # Django (imports django lazily)
    from linearjeph.lof.guards.flask import LofFlask                          # Flask (imports flask lazily)
    from linearjeph.lof.guards.fastapi import lof_dependency                 # FastAPI (imports fastapi lazily)
"""
from .asgi import LofAsgiMiddleware
from .core import GuardRequest, GuardResult, LofGuard, client_ip
from .eventq import EventQueue
from .wsgi import LofWsgiMiddleware

__all__ = ["LofGuard", "GuardRequest", "GuardResult", "client_ip", "EventQueue", "LofWsgiMiddleware", "LofAsgiMiddleware"]
