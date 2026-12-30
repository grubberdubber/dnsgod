# Perfiles de scan

Los perfiles están definidos en código (`internal/engine/engine.go`) y se listan con `dnsgod profiles`.

| Perfil | Tiers | Módulos de ataque | Scope |
| --- | --- | --- | --- |
| `passive` | passive | No | Implícito = dominio target (solo fuentes externas/CT) |
| `active` | passive + active | No | `--scope` explícito obligatorio |
| `deep` | passive + active + deep | No | `--scope` explícito obligatorio |
| `attack` | todos | Sí (`attacks.*`) | `--scope` explícito obligatorio |
| `custom` | passive + active + deep | No | `--scope` explícito obligatorio; elegir módulos con `--modules` |

Notas:

- Un módulo `controlled_attack` nunca se ejecuta con un perfil distinto de `attack`, aunque se pase en `--modules`.
- `custom` sirve para ejecutar un subconjunto: `dnsgod scan example.com --profile custom --scope example.com --modules enumeration.active,assessment.takeover`.
- El perfil controla la concurrencia por defecto (`--concurrency 0`); el operador puede sobrescribirla.
