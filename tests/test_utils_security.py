# tests/test_utils_security.py

import pytest
from datetime import datetime, timedelta
import jwt
from app.utils.security import (
    verify_password,
    get_password_hash,
    create_access_token
)
from app.utils.config import settings


class TestPasswordHashing:
    """Тесты для хеширования и верификации паролей"""

    def test_password_hash_generates_different_hashes(self):
        """Тест: один и тот же пароль генерирует разные хеши (из-за соли)"""
        password = "test_password123"
        hash1 = get_password_hash(password)
        hash2 = get_password_hash(password)
        
        assert hash1 != hash2  # Разные соли

    def test_password_hash_not_equals_plain_password(self):
        """Тест: хеш пароля не равен исходному паролю"""
        password = "mysecretpassword"
        hashed = get_password_hash(password)
        
        assert password != hashed

    def test_verify_password_correct(self):
        """Тест верификации корректного пароля"""
        password = "correct_password"
        hashed = get_password_hash(password)
        
        assert verify_password(password, hashed) is True

    def test_verify_password_incorrect(self):
        """Тест верификации некорректного пароля"""
        password = "correct_password"
        wrong_password = "wrong_password"
        hashed = get_password_hash(password)
        
        assert verify_password(wrong_password, hashed) is False

    def test_verify_password_empty_string(self):
        """Тест верификации пустого пароля"""
        password = ""
        hashed = get_password_hash(password)
        
        assert verify_password(password, hashed) is True
        assert verify_password("nonempty", hashed) is False

    def test_verify_password_special_characters(self):
        """Тест верификации пароля со спецсимволами"""
        password = "P@ssw0rd!#$%^&*()"
        hashed = get_password_hash(password)
        
        assert verify_password(password, hashed) is True

    def test_verify_password_unicode(self):
        """Тест верификации пароля с Unicode символами"""
        password = "пароль_测试_🔐"
        hashed = get_password_hash(password)
        
        assert verify_password(password, hashed) is True

    def test_verify_password_long_password(self):
        """Тест верификации очень длинного пароля"""
        password = "a" * 1000
        hashed = get_password_hash(password)
        
        assert verify_password(password, hashed) is True

    def test_password_hash_is_bcrypt_format(self):
        """Тест: хеш имеет формат bcrypt"""
        password = "test123"
        hashed = get_password_hash(password)
        
        # Bcrypt хеши начинаются с $2a$, $2b$, или $2y$
        assert hashed.startswith(("$2a$", "$2b$", "$2y$"))

    def test_verify_password_case_sensitive(self):
        """Тест: верификация чувствительна к регистру"""
        password = "TestPassword"
        hashed = get_password_hash(password)
        
        assert verify_password("TestPassword", hashed) is True
        assert verify_password("testpassword", hashed) is False
        assert verify_password("TESTPASSWORD", hashed) is False


class TestJWTTokens:
    """Тесты для создания и валидации JWT токенов"""

    def test_create_access_token_basic(self):
        """Тест создания базового access token"""
        data = {"sub": "testuser"}
        token = create_access_token(data)
        
        assert token is not None
        assert isinstance(token, str)
        assert len(token) > 0

    def test_create_access_token_decodes_correctly(self):
        """Тест: созданный токен корректно декодируется"""
        username = "john_doe"
        data = {"sub": username}
        token = create_access_token(data)
        
        decoded = jwt.decode(token, settings.SECRET_KEY, algorithms=[settings.ALGORITHM])
        
        assert decoded["sub"] == username
        assert "exp" in decoded

    def test_create_access_token_with_custom_expiration(self):
        """Тест создания токена с кастомным временем истечения"""
        data = {"sub": "testuser"}
        expires_delta = timedelta(minutes=60)
        token = create_access_token(data, expires_delta)
        
        decoded = jwt.decode(token, settings.SECRET_KEY, algorithms=[settings.ALGORITHM])
        
        # Проверяем, что время истечения примерно через 60 минут
        exp_timestamp = decoded["exp"]
        exp_datetime = datetime.fromtimestamp(exp_timestamp)
        expected_exp = datetime.utcnow() + expires_delta
        
        # Разница должна быть меньше 5 секунд (учитываем время выполнения теста)
        assert abs((exp_datetime - expected_exp).total_seconds()) < 5

    def test_create_access_token_default_expiration(self):
        """Тест создания токена с дефолтным временем истечения (15 минут)"""
        data = {"sub": "testuser"}
        token = create_access_token(data)
        
        decoded = jwt.decode(token, settings.SECRET_KEY, algorithms=[settings.ALGORITHM])
        
        exp_timestamp = decoded["exp"]
        exp_datetime = datetime.fromtimestamp(exp_timestamp)
        expected_exp = datetime.utcnow() + timedelta(minutes=15)
        
        assert abs((exp_datetime - expected_exp).total_seconds()) < 5

    def test_create_access_token_with_additional_claims(self):
        """Тест создания токена с дополнительными данными"""
        data = {
            "sub": "testuser",
            "role": "admin",
            "permissions": ["read", "write", "delete"]
        }
        token = create_access_token(data)
        
        decoded = jwt.decode(token, settings.SECRET_KEY, algorithms=[settings.ALGORITHM])
        
        assert decoded["sub"] == "testuser"
        assert decoded["role"] == "admin"
        assert decoded["permissions"] == ["read", "write", "delete"]

    def test_create_access_token_expired(self):
        """Тест: истекший токен вызывает ошибку при декодировании"""
        data = {"sub": "testuser"}
        expires_delta = timedelta(seconds=-1)  # Уже истек
        token = create_access_token(data, expires_delta)
        
        with pytest.raises(jwt.ExpiredSignatureError):
            jwt.decode(token, settings.SECRET_KEY, algorithms=[settings.ALGORITHM])

    def test_create_access_token_invalid_secret(self):
        """Тест: токен не декодируется с неправильным секретом"""
        data = {"sub": "testuser"}
        token = create_access_token(data)
        
        with pytest.raises(jwt.InvalidSignatureError):
            jwt.decode(token, "wrong_secret_key", algorithms=[settings.ALGORITHM])

    def test_create_access_token_invalid_algorithm(self):
        """Тест: токен не декодируется с неправильным алгоритмом"""
        data = {"sub": "testuser"}
        token = create_access_token(data)
        
        with pytest.raises(jwt.InvalidSignatureError):
            jwt.decode(token, settings.SECRET_KEY, algorithms=["HS512"])

    def test_create_access_token_preserves_data_types(self):
        """Тест: токен сохраняет типы данных"""
        data = {
            "sub": "testuser",
            "user_id": 123,
            "is_active": True,
            "roles": ["admin", "user"]
        }
        token = create_access_token(data)
        
        decoded = jwt.decode(token, settings.SECRET_KEY, algorithms=[settings.ALGORITHM])
        
        assert decoded["user_id"] == 123
        assert decoded["is_active"] is True
        assert isinstance(decoded["roles"], list)

    def test_create_access_token_does_not_modify_original_data(self):
        """Тест: создание токена не модифицирует оригинальные данные"""
        data = {"sub": "testuser", "extra": "data"}
        original_data = data.copy()
        
        create_access_token(data)
        
        assert data == original_data
        assert "exp" not in data  # exp добавляется только в копию

    def test_create_access_token_empty_data(self):
        """Тест создания токена с пустыми данными"""
        data = {}
        token = create_access_token(data)
        
        decoded = jwt.decode(token, settings.SECRET_KEY, algorithms=[settings.ALGORITHM])
        
        assert "exp" in decoded  # exp всегда добавляется

    def test_create_multiple_tokens_are_different(self):
        """Тест: создание нескольких токенов с одинаковыми данными дает разные токены"""
        data = {"sub": "testuser"}
        token1 = create_access_token(data, timedelta(minutes=30))
        
        # Небольшая задержка для изменения timestamp
        import time
        time.sleep(0.01)
        
        token2 = create_access_token(data, timedelta(minutes=30))
        
        # Токены разные из-за разного timestamp в exp
        assert token1 != token2


class TestSecurityIntegration:
    """Интеграционные тесты для security модуля"""

    def test_password_hash_and_jwt_workflow(self):
        """Тест полного workflow: хеширование пароля + создание токена"""
        # Шаг 1: Регистрация пользователя
        username = "newuser"
        password = "securepassword123"
        hashed_password = get_password_hash(password)
        
        # Шаг 2: Логин - проверка пароля
        assert verify_password(password, hashed_password) is True
        
        # Шаг 3: Создание токена после успешного логина
        token_data = {"sub": username}
        token = create_access_token(token_data)
        
        # Шаг 4: Валидация токена
        decoded = jwt.decode(token, settings.SECRET_KEY, algorithms=[settings.ALGORITHM])
        assert decoded["sub"] == username

    def test_failed_login_workflow(self):
        """Тест неудачного логина с неправильным паролем"""
        username = "testuser"
        correct_password = "correct123"
        wrong_password = "wrong456"
        
        hashed_password = get_password_hash(correct_password)
        
        # Попытка логина с неправильным паролем
        is_valid = verify_password(wrong_password, hashed_password)
        
        assert is_valid is False
