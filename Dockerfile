FROM python:3.12-slim
COPY --from=ghcr.io/astral-sh/uv:latest /uv /usr/local/bin/uv
WORKDIR /app

COPY pyproject.toml uv.lock README.md ./
COPY src ./src
RUN uv sync --frozen --no-dev

COPY config ./config
COPY replays/demo ./replays/demo
RUN cp -n config/inventory.example.yaml config/inventory.yaml

ENV PATH="/app/.venv/bin:$PATH" \
    STACKGUARD_MODE=mock \
    STACKGUARD_EXECUTOR_MODE=dry_run
EXPOSE 8000
CMD ["uvicorn", "stackguard.api:app", "--host", "0.0.0.0", "--port", "8000"]