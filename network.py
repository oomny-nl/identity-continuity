"""A TCP relay in front of the directory. Cutting it is the outage in this lab."""

import contextlib
import socket
import threading


class Relay:
    """Forward one local port to another until the connection is cut."""

    def __init__(self, listen: int, target: int) -> None:
        self.listen = listen
        self.target = target
        self._server: socket.socket | None = None
        self._open: set[socket.socket] = set()
        self._lock = threading.Lock()

    def restore(self) -> None:
        """Accept connections. New sign-ins can reach the directory again."""
        if self._server is not None:
            return
        self._server = socket.create_server(("127.0.0.1", self.listen))
        threading.Thread(target=self._accept, args=(self._server,), daemon=True).start()

    def cut(self) -> None:
        """Refuse new connections and drop the existing ones."""
        server, self._server = self._server, None
        if server is not None:
            # shutdown() also wakes the thread that is blocked in accept().
            with contextlib.suppress(OSError):
                server.shutdown(socket.SHUT_RDWR)
            server.close()
        with self._lock:
            connections = list(self._open)
        for connection in connections:
            self._drop(connection)

    def _accept(self, server: socket.socket) -> None:
        while True:
            try:
                client, _ = server.accept()
            except OSError:
                return  # The relay was cut.
            try:
                upstream = socket.create_connection(("127.0.0.1", self.target), timeout=5)
            except OSError:
                client.close()
                continue
            upstream.settimeout(None)
            with self._lock:
                self._open |= {client, upstream}
            for source, sink in ((client, upstream), (upstream, client)):
                threading.Thread(target=self._pump, args=(source, sink), daemon=True).start()

    def _pump(self, source: socket.socket, sink: socket.socket) -> None:
        try:
            while data := source.recv(65536):
                sink.sendall(data)
        except OSError:
            pass  # One side closed or the relay was cut. Both sides are dropped below.
        finally:
            self._drop(source)
            self._drop(sink)

    def _drop(self, connection: socket.socket) -> None:
        with self._lock:
            self._open.discard(connection)
        with contextlib.suppress(OSError):
            connection.shutdown(socket.SHUT_RDWR)
        connection.close()
