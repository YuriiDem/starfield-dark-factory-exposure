"""The error every layer of the service raises to answer with a spec error body (§4)."""
from __future__ import annotations


class ApiError(Exception):
    """A refusal: an HTTP status and an error code, answered as
    `{"error": {"code": ..., "message": ...}}`."""

    def __init__(self, status: int, code: str, message: str):
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message

    def body(self) -> dict:
        """The response body of this refusal."""
        return {"error": {"code": self.code, "message": self.message}}


def invalid(message: str) -> ApiError:
    """422 `validation_failed`."""
    return ApiError(422, "validation_failed", message)


def not_found(message: str = "not found") -> ApiError:
    """404 `not_found`."""
    return ApiError(404, "not_found", message)
