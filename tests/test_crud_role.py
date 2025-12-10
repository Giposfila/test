# tests/test_crud_role.py

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from app.db.base import Base
from app.models.user import Role, Permission
from app.schemas.user import RoleCreate, RoleUpdate, PermissionCreate, PermissionUpdate
from app.crud import role as crud_role

# Создаем in-memory SQLite БД для тестов
SQLALCHEMY_DATABASE_URL = "sqlite:///./test.db"
engine = create_engine(SQLALCHEMY_DATABASE_URL, connect_args={"check_same_thread": False})
TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


@pytest.fixture(scope="function")
def db():
    """Фикстура для создания тестовой БД перед каждым тестом"""
    Base.metadata.create_all(bind=engine)
    db = TestingSessionLocal()
    try:
        yield db
    finally:
        db.close()
        Base.metadata.drop_all(bind=engine)


class TestRoleCRUD:
    """Тесты для CRUD операций с ролями"""

    def test_create_role_success(self, db):
        """Тест успешного создания роли"""
        role_data = RoleCreate(name="admin")
        created_role = crud_role.create_role(db, role_data)
        
        assert created_role.id is not None
        assert created_role.name == "admin"
        assert isinstance(created_role, Role)

    def test_create_role_duplicate_name(self, db):
        """Тест создания роли с дублирующимся именем"""
        role_data = RoleCreate(name="moderator")
        crud_role.create_role(db, role_data)
        
        # Попытка создать роль с тем же именем должна вызвать ошибку
        with pytest.raises(Exception):  # IntegrityError из SQLAlchemy
            crud_role.create_role(db, role_data)

    def test_get_role_by_id_exists(self, db):
        """Тест получения существующей роли по ID"""
        role_data = RoleCreate(name="user")
        created_role = crud_role.create_role(db, role_data)
        
        retrieved_role = crud_role.get_role(db, created_role.id)
        
        assert retrieved_role is not None
        assert retrieved_role.id == created_role.id
        assert retrieved_role.name == "user"

    def test_get_role_by_id_not_exists(self, db):
        """Тест получения несуществующей роли по ID"""
        retrieved_role = crud_role.get_role(db, 999)
        assert retrieved_role is None

    def test_get_role_by_name_exists(self, db):
        """Тест получения существующей роли по имени"""
        role_data = RoleCreate(name="guest")
        created_role = crud_role.create_role(db, role_data)
        
        retrieved_role = crud_role.get_role_by_name(db, "guest")
        
        assert retrieved_role is not None
        assert retrieved_role.name == "guest"
        assert retrieved_role.id == created_role.id

    def test_get_role_by_name_not_exists(self, db):
        """Тест получения несуществующей роли по имени"""
        retrieved_role = crud_role.get_role_by_name(db, "nonexistent")
        assert retrieved_role is None

    def test_update_role_success(self, db):
        """Тест успешного обновления роли"""
        role_data = RoleCreate(name="old_name")
        created_role = crud_role.create_role(db, role_data)
        
        update_data = RoleUpdate(name="new_name")
        updated_role = crud_role.update_role(db, created_role.id, update_data)
        
        assert updated_role is not None
        assert updated_role.id == created_role.id
        assert updated_role.name == "new_name"

    def test_update_role_not_exists(self, db):
        """Тест обновления несуществующей роли"""
        update_data = RoleUpdate(name="new_name")
        updated_role = crud_role.update_role(db, 999, update_data)
        
        assert updated_role is None

    def test_delete_role_success(self, db):
        """Тест успешного удаления роли"""
        role_data = RoleCreate(name="to_delete")
        created_role = crud_role.create_role(db, role_data)
        
        result = crud_role.delete_role(db, created_role.id)
        
        assert result is True
        assert crud_role.get_role(db, created_role.id) is None

    def test_delete_role_not_exists(self, db):
        """Тест удаления несуществующей роли"""
        result = crud_role.delete_role(db, 999)
        assert result is False

    def test_get_all_roles_empty(self, db):
        """Тест получения всех ролей из пустой БД"""
        roles = crud_role.get_all_roles(db, skip=0, limit=10)
        assert len(roles) == 0

    def test_get_all_roles_with_data(self, db):
        """Тест получения всех ролей с данными"""
        crud_role.create_role(db, RoleCreate(name="role1"))
        crud_role.create_role(db, RoleCreate(name="role2"))
        crud_role.create_role(db, RoleCreate(name="role3"))
        
        roles = crud_role.get_all_roles(db, skip=0, limit=10)
        
        assert len(roles) == 3
        role_names = [r.name for r in roles]
        assert "role1" in role_names
        assert "role2" in role_names
        assert "role3" in role_names

    def test_get_all_roles_pagination(self, db):
        """Тест пагинации при получении ролей"""
        for i in range(5):
            crud_role.create_role(db, RoleCreate(name=f"role{i}"))
        
        # Пропускаем 2, берем 2
        roles = crud_role.get_all_roles(db, skip=2, limit=2)
        
        assert len(roles) == 2


class TestPermissionCRUD:
    """Тесты для CRUD операций с разрешениями"""

    def test_create_permission_success(self, db):
        """Тест успешного создания разрешения"""
        perm_data = PermissionCreate(name="read_users")
        created_perm = crud_role.create_permission(db, perm_data)
        
        assert created_perm.id is not None
        assert created_perm.name == "read_users"
        assert isinstance(created_perm, Permission)

    def test_create_permission_duplicate_name(self, db):
        """Тест создания разрешения с дублирующимся именем"""
        perm_data = PermissionCreate(name="write_users")
        crud_role.create_permission(db, perm_data)
        
        with pytest.raises(Exception):  # IntegrityError
            crud_role.create_permission(db, perm_data)

    def test_get_permission_by_id_exists(self, db):
        """Тест получения существующего разрешения по ID"""
        perm_data = PermissionCreate(name="delete_users")
        created_perm = crud_role.create_permission(db, perm_data)
        
        retrieved_perm = crud_role.get_permission(db, created_perm.id)
        
        assert retrieved_perm is not None
        assert retrieved_perm.id == created_perm.id
        assert retrieved_perm.name == "delete_users"

    def test_get_permission_by_id_not_exists(self, db):
        """Тест получения несуществующего разрешения по ID"""
        retrieved_perm = crud_role.get_permission(db, 999)
        assert retrieved_perm is None

    def test_update_permission_success(self, db):
        """Тест успешного обновления разрешения"""
        perm_data = PermissionCreate(name="old_permission")
        created_perm = crud_role.create_permission(db, perm_data)
        
        update_data = PermissionUpdate(name="new_permission")
        updated_perm = crud_role.update_permission(db, created_perm.id, update_data)
        
        assert updated_perm is not None
        assert updated_perm.id == created_perm.id
        assert updated_perm.name == "new_permission"

    def test_update_permission_not_exists(self, db):
        """Тест обновления несуществующего разрешения"""
        update_data = PermissionUpdate(name="new_permission")
        updated_perm = crud_role.update_permission(db, 999, update_data)
        
        assert updated_perm is None

    def test_delete_permission_success(self, db):
        """Тест успешного удаления разрешения"""
        perm_data = PermissionCreate(name="to_delete")
        created_perm = crud_role.create_permission(db, perm_data)
        
        result = crud_role.delete_permission(db, created_perm.id)
        
        assert result is True
        assert crud_role.get_permission(db, created_perm.id) is None

    def test_delete_permission_not_exists(self, db):
        """Тест удаления несуществующего разрешения"""
        result = crud_role.delete_permission(db, 999)
        assert result is False

    def test_get_all_permissions_empty(self, db):
        """Тест получения всех разрешений из пустой БД"""
        permissions = crud_role.get_all_permissions(db, skip=0, limit=10)
        assert len(permissions) == 0

    def test_get_all_permissions_with_data(self, db):
        """Тест получения всех разрешений с данными"""
        crud_role.create_permission(db, PermissionCreate(name="perm1"))
        crud_role.create_permission(db, PermissionCreate(name="perm2"))
        crud_role.create_permission(db, PermissionCreate(name="perm3"))
        
        permissions = crud_role.get_all_permissions(db, skip=0, limit=10)
        
        assert len(permissions) == 3
        perm_names = [p.name for p in permissions]
        assert "perm1" in perm_names
        assert "perm2" in perm_names
        assert "perm3" in perm_names

    def test_get_all_permissions_pagination(self, db):
        """Тест пагинации при получении разрешений"""
        for i in range(5):
            crud_role.create_permission(db, PermissionCreate(name=f"perm{i}"))
        
        permissions = crud_role.get_all_permissions(db, skip=1, limit=3)
        assert len(permissions) == 3


class TestRolePermissionRelationship:
    """Тесты для связи между ролями и разрешениями"""

    def test_add_permission_to_role_success(self, db):
        """Тест успешного добавления разрешения к роли"""
        role = crud_role.create_role(db, RoleCreate(name="admin"))
        perm = crud_role.create_permission(db, PermissionCreate(name="manage_users"))
        
        updated_role = crud_role.add_permission_to_role(db, role, perm)
        
        assert perm in updated_role.permissions
        assert len(updated_role.permissions) == 1

    def test_add_permission_to_role_already_exists(self, db):
        """Тест добавления уже существующего разрешения к роли"""
        role = crud_role.create_role(db, RoleCreate(name="admin"))
        perm = crud_role.create_permission(db, PermissionCreate(name="manage_users"))
        
        crud_role.add_permission_to_role(db, role, perm)
        updated_role = crud_role.add_permission_to_role(db, role, perm)
        
        # Разрешение не должно дублироваться
        assert len(updated_role.permissions) == 1

    def test_add_multiple_permissions_to_role(self, db):
        """Тест добавления нескольких разрешений к роли"""
        role = crud_role.create_role(db, RoleCreate(name="moderator"))
        perm1 = crud_role.create_permission(db, PermissionCreate(name="read_posts"))
        perm2 = crud_role.create_permission(db, PermissionCreate(name="edit_posts"))
        perm3 = crud_role.create_permission(db, PermissionCreate(name="delete_posts"))
        
        crud_role.add_permission_to_role(db, role, perm1)
        crud_role.add_permission_to_role(db, role, perm2)
        updated_role = crud_role.add_permission_to_role(db, role, perm3)
        
        assert len(updated_role.permissions) == 3
        assert perm1 in updated_role.permissions
        assert perm2 in updated_role.permissions
        assert perm3 in updated_role.permissions

    def test_remove_permission_from_role_success(self, db):
        """Тест успешного удаления разрешения из роли"""
        role = crud_role.create_role(db, RoleCreate(name="admin"))
        perm = crud_role.create_permission(db, PermissionCreate(name="manage_users"))
        
        crud_role.add_permission_to_role(db, role, perm)
        updated_role = crud_role.remove_permission_from_role(db, role, perm)
        
        assert perm not in updated_role.permissions
        assert len(updated_role.permissions) == 0

    def test_remove_permission_from_role_not_exists(self, db):
        """Тест удаления несуществующего разрешения из роли"""
        role = crud_role.create_role(db, RoleCreate(name="admin"))
        perm = crud_role.create_permission(db, PermissionCreate(name="manage_users"))
        
        # Разрешение не было добавлено, попытка удалить вызовет ValueError
        with pytest.raises(ValueError):
            crud_role.remove_permission_from_role(db, role, perm)
