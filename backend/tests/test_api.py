import os
import unittest
from tempfile import TemporaryDirectory

TEST_DB_DIR = TemporaryDirectory()
os.environ["SPAM_GUARD_SECRET"] = "test-secret-value-that-is-at-least-32-characters"
os.environ["SPAM_GUARD_TOKEN_KEY"] = "MDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDA="
os.environ["SPAM_GUARD_DATABASE_URL"] = f"sqlite:///{TEST_DB_DIR.name}/test.db"

from fastapi.testclient import TestClient

from app.main import app


class SpamGuardApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.client = TestClient(app)
        cls.email = "qa@example.com"
        cls.password = "SecurePassword123!"
        registration = cls.client.post(
            "/api/auth/register",
            json={"email": cls.email, "password": cls.password},
        )
        if registration.status_code != 200:
            raise AssertionError(registration.text)

    def test_health_and_login(self):
        health = self.client.get("/health")
        self.assertEqual(health.status_code, 200)
        self.assertEqual(health.json()["status"], "ok")

        login = self.client.post(
            "/api/auth/login",
            json={"email": self.email, "password": self.password},
        )
        self.assertEqual(login.status_code, 200)
        self.assertTrue(login.json()["token"])

    def test_chat_uses_detector_and_rejects_empty_input(self):
        token = self._login()
        headers = {"Authorization": f"Bearer {token}"}

        empty = self.client.post("/api/chat", headers=headers, json={"message": "   "})
        self.assertEqual(empty.status_code, 422)

        suspicious = self.client.post(
            "/api/chat",
            headers=headers,
            json={"message": "Analyze: Your bank account is suspended. Verify now: https://example.test"},
        )
        self.assertEqual(suspicious.status_code, 200)
        body = suspicious.json()
        self.assertIn("analysis", body)
        self.assertEqual(body["analysis"]["classification"], "phishing")

    def test_unauthorized_access_is_rejected(self):
        response = self.client.get("/api/history")
        self.assertEqual(response.status_code, 401)

    @classmethod
    def tearDownClass(cls):
        cls.client.close()
        from app.database import engine
        engine.dispose()
        TEST_DB_DIR.cleanup()

    def _login(self):
        response = self.client.post(
            "/api/auth/login",
            json={"email": self.email, "password": self.password},
        )
        self.assertEqual(response.status_code, 200)
        return response.json()["token"]


if __name__ == "__main__":
    unittest.main()
