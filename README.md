# Secure Authentication & Authorization Service (Rust)

Este proyecto es una implementación de referencia para un sistema de identidad moderno, seguro y escalable, diseñado para ser el núcleo de autenticación de múltiples servicios (Microservices Architecture).

Construido con **Rust** para garantizar seguridad de memoria y rendimiento, **PostgreSQL** para persistencia relacional robusta, y **Redis** para gestión de sesiones efímera y listas negras de tokens.

---

## 🛡️ Modelo de Amenazas y Decisiones de Seguridad

Diseñamos este sistema asumiendo que **la red es hostil** y que **la base de datos podría verse comprometida**.

### 1. Hashing de Contraseñas

- **Decisión**: Usamos **Argon2id**.
- **Por qué**: Es el ganador de la _Password Hashing Competition_. A diferencia de bcrypt, Argon2 es resistente a ataques por GPU/ASIC ("memory-hard").
- **Configuración**: Forzamos un consumo de memoria significativo para que la fuerza bruta sea económicamente inviable para un atacante.

### 2. Gestión de Tokens (JWT + Refresh)

- **Access Token**: Vida corta (ej: 15 min). Stateless. Contiene claims mínimos (ID, Rol). Si es robado, el daño es temporal.
- **Refresh Token**: Vida larga (ej: 7 días). Stateful (almacenado en DB/Redis). Opaco (solo el backend sabe qué significa).
- **Rotación**: Cada vez que se usa un Refresh Token, se emite uno nuevo y se invalida el anterior. Esto detecta robos: si un atacante usa un token viejo, invalidamos toda la cadena de confianza del usuario (Replay Attack detection).

### 3. Revocación

- Los JWT son "imposibles" de revocar por diseño hasta que expiran.
- **Solución**: Usamos una **Blacklist en Redis** con TTL igual a la expiración del token. Al hacer logout o cambiar password, el JTI (JWT ID) se añade a la blacklist. El middleware revisa esto en < 1ms.

### 4. Capas de Defensa

- **Rate Limiting**: (Pendiente de implementación en infra) Para evitar ataques de fuerza bruta al login.
- **Input Validation**: Usamos la crate `validator` para asegurar que los emails sean emails y los passwords cumplan complejidad antes de tocar la lógica de negocio.
- **Typing Fuerte**: El uso de Rust y tipos como `UserRole` evita errores lógicos comunes (como pasar un string "admin" mal escrito).

---

## 🏗️ Arquitectura del Proyecto

Seguimos una arquitectura limpia (Clean Architecture / Hexagonal simplificada) para desacoplar el dominio de la infraestructura.

```text
src/
├── api/             # Capa de Entrada (HTTP)
│   ├── dtos/        # Data Transfer Objects (Contratos de API)
│   ├── routes/      # Definición de endpoints
│   └── middleware/  # Lógica transversal (Auth Guard)
├── core/            # (Opcional) Lógica de negocio pura agnóstica
├── domain/          # Entidades y Reglas de Negocio (User, Role)
├── infra/           # Implementaciones concretas
│   ├── db/          # Postgres Connection
│   ├── cache/       # Redis Connection
│   ├── security/    # Implementación de Token y Hashing (Argon2, JWT)
│   └── repo/        # Repositorios (Acceso a datos)
├── config/          # Carga de variables de entorno segura
└── main.rs          # Entry point y wiring
```

### Por qué esta estructura

- **Testabilidad**: Podemos mockear `UserRepository` para probar la lógica de registro sin levantar una base de datos real.
- **Mantenibilidad**: Si mañana cambiamos Redis por Memcached, solo tocamos `src/infra/cache`. El resto del código no se entera.
- **Seguridad**: Los secretos y la lógica criptográfica están aislados en `infra/security`, reduciendo el riesgo de errores por desarrolladores junior tocando código sensible.

---

## 🚀 Cómo correr el proyecto

### Prerrequisitos

- Docker y Docker Compose
- Rust (si quieres correrlo sin docker)

### Inicio Rápido

```bash
# Levantar todo el stack (BD, Redis, API, Frontend dummy)
docker-compose up --build
```

El servicio estará disponible en:

- API: `http://localhost:3000`
- Frontend Demo: `http://localhost:8080`

---

## 🚧 Estado del Proyecto (WIP)

### Implementado ✅

- Estructura de carpetas profesional.
- Configuración de Docker Multistage (imagen final ligera y segura).
- Conexión a Postgres y Redis con pools eficientes.
- Lógica de Hashing con Argon2.
- Lógica de Generación/Validación de JWT.
- Middleware de Autenticación.

### Pendiente 📝

- Implementar los cuerpos de los handlers (`register`, `login`) con la lógica real de base de datos (actualmente son mocks).
- Implementar el Rate Limiter (usando `tower-governor`).
- Tests de integración.

---

**Autor**: Backend Engineer Senior  
**Licencia**: MIT
