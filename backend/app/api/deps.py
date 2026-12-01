"""Shared FastAPI dependencies."""

from fastapi import Request

from app.db import Repository


def get_repo(request: Request) -> Repository:
    return request.app.state.repo
