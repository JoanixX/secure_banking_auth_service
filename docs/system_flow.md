# Documentación del Sistema de Autenticación

## Casos de Uso

1. **Registro de Usuario**: El sistema valida el email, hashea la contraseña y persiste al usuario.
2. **Login**: Verificación de credenciales y emisión de par de tokens (Access + Refresh).
3. **Refrescar Token**: Rotación automática de refresh tokens para extender la sesión sin re-autenticar.
4. **Logout**: Invalidación de tokens mediante blacklist en Redis.

## Flujo de Seguridad

1. El cliente envía credenciales.
2. El backend verifica contra Postgres.
3. El backend genera un JTI único para el JWT.
4. El backend guarda el refresh token en Redis con un TTL.
5. El cliente adjunta el JWT en el header `Authorization: Bearer <token>`.
