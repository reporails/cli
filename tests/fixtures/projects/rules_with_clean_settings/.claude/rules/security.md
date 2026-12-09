# Security

Validate every request body with `pydantic` models before it reaches a handler.
Never log the `Authorization` header or any token value.
