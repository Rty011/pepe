import uuid

import requests
from django.conf import settings
from django.contrib.auth import get_user_model
from rest_framework.exceptions import APIException
from rest_framework_simplejwt.tokens import RefreshToken

User = get_user_model()


class GoogleAuthError(APIException):
    status_code = 400
    default_detail = "Не удалось обменять code на токен Google."
    default_code = "google_auth_failed"

    def __init__(self, detail, status_code=None):
        super().__init__(detail)
        if status_code is not None:
            self.status_code = status_code


def exchange_google_code(code):
    if not code or not code.strip():
        raise GoogleAuthError("Поле code обязательно.", status_code=400)

    client_id = getattr(settings, "GOOGLE_CLIENT_ID", None)
    client_secret = getattr(settings, "GOOGLE_CLIENT_SECRET", None)
    redirect_uri = getattr(settings, "GOOGLE_REDIRECT_URI", None)

    if not all([client_id, client_secret, redirect_uri]):
        raise GoogleAuthError("Не удалось обменять code на токен Google.", status_code=500)

    token_response = requests.post(
        "https://oauth2.googleapis.com/token",
        data={
            "code": code,
            "client_id": client_id,
            "client_secret": client_secret,
            "redirect_uri": redirect_uri,
            "grant_type": "authorization_code",
        },
        timeout=10,
    )

    if token_response.status_code != 200:
        payload = token_response.json() if token_response.content else {}
        error = payload.get("error") or "invalid_grant"
        description = payload.get("error_description") or payload.get("error") or "Код авторизации отклонён Google."
        status_code = 400 if error in {"invalid_grant", "invalid_request"} else 401
        raise GoogleAuthError(f"Не удалось обменять code на токен Google: {description}", status_code=status_code)

    token_data = token_response.json()
    access_token = token_data.get("access_token")
    if not access_token:
        raise GoogleAuthError("Не удалось обменять code на токен Google.", status_code=401)

    user_info_response = requests.get(
        "https://www.googleapis.com/oauth2/v2/userinfo",
        headers={"Authorization": f"Bearer {access_token}"},
        timeout=10,
    )

    if user_info_response.status_code != 200:
        raise GoogleAuthError("Токен Google недействителен или истёк.", status_code=401)

    profile = user_info_response.json()
    email = (profile.get("email") or "").strip()
    if not email:
        raise GoogleAuthError("Не удалось получить email из профиля Google.", status_code=401)

    user = User.objects.filter(email__iexact=email).first()
    created = False

    if user is None:
        base_username = email.split("@")[0] or "google_user"
        username = base_username
        suffix = 1
        while User.objects.filter(username=username).exists():
            username = f"{base_username}_{suffix}"
            suffix += 1

        user = User.objects.create_user(
            username=username,
            email=email,
            first_name=profile.get("given_name") or "",
            last_name=profile.get("family_name") or "",
        )
        created = True
    else:
        updated_fields = []
        if not user.first_name and profile.get("given_name"):
            user.first_name = profile.get("given_name")
            updated_fields.append("first_name")
        if not user.last_name and profile.get("family_name"):
            user.last_name = profile.get("family_name")
            updated_fields.append("last_name")
        if not user.email:
            user.email = email
            updated_fields.append("email")
        if updated_fields:
            user.save(update_fields=updated_fields)

    refresh = RefreshToken.for_user(user)
    return {
        "access": str(refresh.access_token),
        "refresh": str(refresh),
        "user": {
            "id": user.id,
            "email": user.email,
            "first_name": user.first_name,
            "last_name": user.last_name,
        },
        "is_new_user": created,
    }
