import importlib.util
import os
from pathlib import Path
import shutil
import ssl
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch


spec = importlib.util.spec_from_file_location(
    "opensearch_app", Path(__file__).resolve().parents[1] / "src" / "app.py"
)
app_module = importlib.util.module_from_spec(spec)
# These tests exercise the app's real loader and request path without starting the SDK.
with patch.dict(sys.modules, {"shuffle_sdk": SimpleNamespace(AppBase=object)}):
    spec.loader.exec_module(app_module)


@unittest.skipUnless(shutil.which("openssl"), "openssl is required for TLS fixtures")
class PemTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fixtures = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.fixtures.cleanup)
        cert = Path(cls.fixtures.name) / "cert.pem"
        key = Path(cls.fixtures.name) / "key.pem"
        subprocess.run(
            [
                "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                "-keyout", str(key), "-out", str(cert), "-days", "1",
                "-subj", "/CN=localhost",
            ],
            check=True, capture_output=True,
        )
        cls.cert = cert.read_text()
        cls.key = key.read_text()

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        original = tempfile.NamedTemporaryFile
        factory = patch.object(
            app_module.tempfile, "NamedTemporaryFile",
            side_effect=lambda **kwargs: original(dir=self.tmp.name, **kwargs),
        )
        factory.start()
        self.addCleanup(factory.stop)
        self.app = app_module.OpenSearch.__new__(app_module.OpenSearch)
        self.app.get_file = Mock(side_effect=AssertionError("Unexpected file lookup"))

    def test_inline_pem_formats_load_in_openssl(self):
        formats = {
            "multiline": lambda value: value,
            "crlf": lambda value: value.replace("\n", "\r\n"),
            "single_line": lambda value: value.replace("\n", ""),
            "space_folded": lambda value: value.replace("\n", " "),
            "escaped_newlines": lambda value: value.replace("\n", "\\n"),
            "escaped_crlf": lambda value: value.replace("\n", "\\r\\n"),
        }
        for name, encode in formats.items():
            with self.subTest(format=name):
                cert = self.app._load_file_or_value(encode(self.cert), "_cert.pem")
                key = self.app._load_file_or_value(encode(self.key), "_key.pem")
                context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                context.load_verify_locations(cafile=cert)
                context.load_cert_chain(certfile=cert, keyfile=key)
                self.assertEqual(os.stat(key).st_mode & 0o777, 0o600)

    def test_certificate_bundle_preserves_both_blocks(self):
        bundle = (self.cert + self.cert).replace("\n", "")
        path = self.app._load_file_or_value(bundle, "_ca.pem")
        normalized = Path(path).read_text()
        self.assertEqual(normalized.count("-----BEGIN CERTIFICATE-----"), 2)
        ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).load_verify_locations(cafile=path)

    def test_bytes_and_file_data_still_work(self):
        for value in (self.cert.encode(), {"data": self.cert}, [self.cert]):
            with self.subTest(type=type(value).__name__):
                path = self.app._load_file_or_value(value, "_ca.pem")
                ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).load_verify_locations(cafile=path)

    def test_existing_file_path_is_unchanged(self):
        path = Path(self.tmp.name) / "existing.pem"
        path.write_text(self.cert)
        self.assertEqual(self.app._load_file_or_value(str(path), "_ca.pem"), str(path))
        self.assertEqual(path.read_text(), self.cert)

    def test_file_id_still_uses_sdk(self):
        self.app.get_file.side_effect = None
        self.app.get_file.return_value = {"success": True, "data": self.cert.encode()}
        path = self.app._load_file_or_value("existing-file-id", "_ca.pem")
        self.app.get_file.assert_called_once_with("existing-file-id")
        ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).load_verify_locations(cafile=path)

    def test_invalid_certificate_is_still_rejected(self):
        pem = "-----BEGIN CERTIFICATE-----not-a-certificate-----END CERTIFICATE-----"
        path = self.app._load_file_or_value(pem, "_ca.pem")
        with self.assertRaises(ssl.SSLError):
            ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).load_verify_locations(cafile=path)

    def test_combined_certificate_and_key(self):
        combined = (self.cert + self.key).replace("\n", "")
        path = self.app._load_file_or_value(combined, "_combined.pem")
        ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).load_cert_chain(path)

    def test_removed_auth_fields_do_not_add_http_auth(self):
        response = Mock(status_code=200, text="{}", headers={}, url="https://localhost:9200", ok=True)
        response.json.return_value = {}
        with patch.object(app_module.requests, "request", return_value=response) as send:
            result = self.app.cluster_health(
                base_url="https://localhost:9200",
                username="unused-user", password="unused-password", api_key="unused-key",
            )
        self.assertTrue(result["success"])
        self.assertNotIn("auth", send.call_args.kwargs)
        self.assertNotIn("Authorization", send.call_args.kwargs["headers"])
        self.assertIs(send.call_args.kwargs["verify"], True)

    def test_list_indices_passes_valid_mtls_files_with_verification_enabled(self):
        def request(**kwargs):
            self.assertEqual(kwargs["method"], "GET")
            self.assertEqual(kwargs["url"], "https://localhost:9200/_cat/indices")
            self.assertIsInstance(kwargs["verify"], str)
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.load_verify_locations(cafile=kwargs["verify"])
            context.load_cert_chain(*kwargs["cert"])
            return SimpleNamespace(
                status_code=200, text="[]", json=lambda: [], headers={},
                url=kwargs["url"], ok=True,
            )

        with patch.object(app_module.requests, "request", side_effect=request) as send:
            result = self.app.list_indices(
                base_url="https://localhost:9200",
                client_cert=self.cert.replace("\n", ""),
                client_key=self.key.replace("\n", " "),
                ca_cert=self.cert.replace("\n", "\\n"),
                verify="true",
            )
        self.assertTrue(result["success"])
        send.assert_called_once()


if __name__ == "__main__":
    unittest.main()
