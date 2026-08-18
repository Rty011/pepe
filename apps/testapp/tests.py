from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.test import TestCase, override_settings
from django.urls import reverse
from rest_framework.test import APIClient

User = get_user_model()


class GoogleAuthAPITestCase(TestCase):
    def setUp(self):
        self.client = APIClient()
        self.url = reverse("google-auth")

    @override_settings(
        GOOGLE_CLIENT_ID="test-client-id",
        GOOGLE_CLIENT_SECRET="test-client-secret",
        GOOGLE_REDIRECT_URI="http://localhost:8000/google/callback",
    )
    @patch("apps.testapp.services.requests.post")
    @patch("apps.testapp.services.requests.get")
    def test_google_auth_creates_new_user_and_returns_jwt(self, mock_get, mock_post):
        mock_post.return_value.status_code = 200
        mock_post.return_value.json.return_value = {"access_token": "google-access-token"}

        mock_get.return_value.status_code = 200
        mock_get.return_value.json.return_value = {
            "email": "newuser@example.com",
            "given_name": "New",
            "family_name": "User",
        }

        response = self.client.post(self.url, {"code": "valid-code"}, format="json")

        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.data["is_new_user"])
        self.assertIn("access", response.data)
        self.assertIn("refresh", response.data)
        self.assertTrue(User.objects.filter(email="newuser@example.com").exists())

    @override_settings(
        GOOGLE_CLIENT_ID="test-client-id",
        GOOGLE_CLIENT_SECRET="test-client-secret",
        GOOGLE_REDIRECT_URI="http://localhost:8000/google/callback",
    )
    @patch("apps.testapp.services.requests.post")
    @patch("apps.testapp.services.requests.get")
    def test_google_auth_returns_existing_user_flag(self, mock_get, mock_post):
        user = User.objects.create_user(
            username="existing-user",
            email="existing@example.com",
            first_name="Existing",
            last_name="User",
        )

        mock_post.return_value.status_code = 200
        mock_post.return_value.json.return_value = {"access_token": "google-access-token"}

        mock_get.return_value.status_code = 200
        mock_get.return_value.json.return_value = {
            "email": "existing@example.com",
            "given_name": "Existing",
            "family_name": "User",
        }

        response = self.client.post(self.url, {"code": "valid-code"}, format="json")

        self.assertEqual(response.status_code, 200)
        self.assertFalse(response.data["is_new_user"])
        self.assertEqual(response.data["user"]["email"], user.email)

    @override_settings(
        GOOGLE_CLIENT_ID="test-client-id",
        GOOGLE_CLIENT_SECRET="test-client-secret",
        GOOGLE_REDIRECT_URI="http://localhost:8000/google/callback",
    )
    @patch("apps.testapp.services.requests.post")
    def test_google_auth_invalid_code_returns_400(self, mock_post):
        mock_post.return_value.status_code = 400
        mock_post.return_value.json.return_value = {"error": "invalid_grant"}

        response = self.client.post(self.url, {"code": "bad-code"}, format="json")

        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.data["detail"], "Не удалось обменять code на токен Google: invalid_grant")
