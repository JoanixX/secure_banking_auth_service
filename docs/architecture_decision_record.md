# Architecture Decision Record (ADR) - Secure Auth Service

## Contexto

El servicio de autenticación es el componente más crítico en términos de seguridad y robustez. Un error aquí compromete a todo el ecosistema. Por lo tanto, la prioridad es la testabilidad absoluta y el aislamiento de las reglas de seguridad.

## Decisión: Arquitectura Hexagonal (Ports & Adapters)

Hemos optado por **Arquitectura Hexagonal**.

### Razón Técnica

1. **Aislamiento del Dominio**: La lógica de cómo se genera un token, se rotan las llaves y se valida un password vive en `core/` y es 100% independiente de si usamos Postgres o Redis.
2. **Testabilidad**: Podemos inyectar "mocks" de los repositorios para probar casos de borde de seguridad sin infraestructura real.
3. **Robustez**: Al usar "Ports" (Traits), obligamos a que cualquier cambio en la infraestructura cumpla con el contrato definido por el negocio.

## Consecuencias

- **Positivas**: Máxima mantenibilidad a largo plazo, seguridad verificable mediante tests unitarios, facilidad para rotar proveedores de servicios (ej. cambiar Redis por Memcached).
- **Negativas**: Ligero aumento en la complejidad inicial del código debido a la inyección de dependencias y el uso de Traits.

---

_Documento creado por el Staff Engineer para el equipo de Seguridad._
