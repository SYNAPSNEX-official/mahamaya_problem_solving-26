"""Shared error types for the API and core modules."""


class APIError(Exception):
    """Structured error that is serialised to JSON by the Flask error handlers."""

    def __init__(self, status, code, message, details=None):
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message
        self.details = details or []

    def to_dict(self):
        return {
            "error": {
                "code": self.code,
                "message": self.message,
                "details": self.details,
            }
        }


class ValidationError(APIError):
    def __init__(self, code, message, details=None, status=422):
        super().__init__(status=status, code=code, message=message, details=details)
