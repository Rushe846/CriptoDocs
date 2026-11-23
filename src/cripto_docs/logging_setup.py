"""Configuración de logging. Nunca registrar secretos."""
import logging

LOGGER_NAME = "cripto_docs"


def setup_logging(verbose: bool = False) -> logging.Logger:
    logger = logging.getLogger(LOGGER_NAME)
    logger.setLevel(logging.DEBUG if verbose else logging.WARNING)
    if not logger.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(
            logging.Formatter("[%(levelname)s] %(name)s.%(module)s: %(message)s")
        )
        logger.addHandler(handler)
    return logger


def get_logger(name: str) -> logging.Logger:
    """Uso: log = get_logger(__name__)"""
    return logging.getLogger(f"{LOGGER_NAME}.{name.split('.')[-1]}")