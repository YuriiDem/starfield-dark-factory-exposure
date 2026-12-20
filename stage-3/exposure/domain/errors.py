"""The one error the domain raises: a refusal the HTTP layer turns into an error response."""


class DomainError(Exception):
    """A request the domain refuses, with the HTTP status and error code of the spec."""

    def __init__(self, status: int, code: str, message: str):
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message

    def __repr__(self) -> str:
        return f"DomainError({self.status}, {self.code!r}, {self.message!r})"
