from rest_framework import status
from rest_framework.permissions import AllowAny
from rest_framework.response import Response
from rest_framework.views import APIView

from .serializers import GoogleAuthSerializer
from .services import GoogleAuthError, exchange_google_code


class GoogleAuthAPIView(APIView):
    permission_classes = [AllowAny]

    def post(self, request, *args, **kwargs):
        serializer = GoogleAuthSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)

        try:
            data = exchange_google_code(serializer.validated_data["code"])
        except GoogleAuthError as exc:
            return Response({"detail": str(exc.detail)}, status=exc.status_code)

        return Response(data, status=status.HTTP_200_OK)
