"""Reader WebDAV import service. Standard library only for easy offline builds."""
from .service import create_app, AppConfig
__all__ = ["create_app", "AppConfig"]
