import logging
import sys

try:
    import structlog
except ImportError:  # pragma: no cover - depends on runtime installation
    structlog = None


class _FallbackLogger:
    def __init__(self, name: str):
        self._logger = logging.getLogger(name)

    def _log(self, level: str, event: str, **kwargs):
        message = str(event)
        if kwargs:
            context = " ".join(f"{key}={value}" for key, value in kwargs.items())
            message = f"{message} {context}"
        getattr(self._logger, level)(message)

    def debug(self, event: str, **kwargs):
        self._log("debug", event, **kwargs)

    def info(self, event: str, **kwargs):
        self._log("info", event, **kwargs)

    def warning(self, event: str, **kwargs):
        self._log("warning", event, **kwargs)

    def error(self, event: str, **kwargs):
        self._log("error", event, **kwargs)

def setup_logging(level: str = "INFO"):
    # Clear existing handlers
    root = logging.getLogger()
    if root.handlers:
        for handler in root.handlers:
            root.removeHandler(handler)
            
    logging.basicConfig(
        format="%(message)s",
        stream=sys.stdout,
        level=getattr(logging, level.upper(), logging.INFO)
    )

    if structlog is not None:
        structlog.configure(
            processors=[
                structlog.stdlib.add_log_level,
                structlog.stdlib.add_logger_name,
                structlog.processors.TimeStamper(fmt="iso", utc=True),
                structlog.processors.StackInfoRenderer(),
                structlog.processors.format_exc_info,
                structlog.processors.UnicodeDecoder(),
                # For local readability, render beautiful console key-values;
                # can be swapped with JSONRenderer for automated pipelines.
                structlog.dev.ConsoleRenderer(colors=True)
            ],
            context_class=dict,
            logger_factory=structlog.stdlib.LoggerFactory(),
            wrapper_class=structlog.stdlib.BoundLogger,
            cache_logger_on_first_use=True,
        )

def get_logger(name: str):
    if structlog is not None:
        return structlog.get_logger(name)
    return _FallbackLogger(name)
