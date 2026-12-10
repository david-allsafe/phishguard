import socket

import pytest


@pytest.fixture
def sem_rede(monkeypatch):
    """Falha na primeira tentativa de abrir uma ligação ou de resolver um nome."""
    def bloquear(*args, **kwargs):
        raise AssertionError("Tentativa de acesso à rede (viola REQ06)")

    for nome in ("socket", "create_connection", "getaddrinfo", "gethostbyname",
                 "gethostbyname_ex", "gethostbyaddr", "getnameinfo"):
        monkeypatch.setattr(socket, nome, bloquear)
