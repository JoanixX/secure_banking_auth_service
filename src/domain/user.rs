use uuid::Uuid;
use chrono::{DateTime, Utc};
use serde::{Serialize, Deserialize};

// esta es la entidad de usuario pura.
// representa cómo se ve un usuario en nuestro dominio, independiente de la bbdd.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct User {
    pub id: Uuid,
    pub email: String,
    // el password nunca debe salir del backend en texto plano, por ende acá ya debería estar hasheado.
    // usamos 'skip_serializing' para asegurar que nunca se envíe por json accidentalmente.
    #[serde(skip_serializing)]
    pub password_hash: String,
    pub role: UserRole, // enum para roles
    pub is_active: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum UserRole {
    Admin,
    User,
    Moderator,
}

// implementación de métodos útiles para el dominio.
impl User {
    pub fn new(email: String, password_hash: String, role: UserRole) -> Self {
        Self {
            id: Uuid::new_v4(),
            email,
            password_hash,
            role,
            is_active: true,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        }
    }
}
