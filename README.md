# Zero Trust HCE — Arquitectura de Seguridad para Historias Clínicas Electrónicas en la Nube

**Trabajo Fin de Máster — Máster Universitario en Ciberseguridad**  
Università Telematica e-Campus | Alumno: Sebastián Rodríguez | Tutora: María Raquel Ayas Sánchez

---

## Descripción

Este repositorio contiene el diseño, implementación y evaluación experimental de una arquitectura **Zero Trust** para la protección de Historias Clínicas Electrónicas (HCE) en entornos cloud, comparada contra una línea base RBAC tradicional.

**Pregunta de investigación:**  
*¿Cómo impacta la implementación de una arquitectura Zero Trust en la reducción de accesos no autorizados a HCE desplegadas en la nube, en comparación con una arquitectura basada únicamente en RBAC?*

---

## Arquitectura

┌─────────────────────────────────────────────────────────┐
│ Cliente (Browser) │
└──────────────────────────┬──────────────────────────────┘
│ OAuth 2.0 / OpenID Connect
┌──────────────────────────▼──────────────────────────────┐
│ Keycloak 23.0 — Identity Provider │
│ MFA (TOTP) · RBAC · ABAC · JWT (15 min) │
└──────────────────────────┬──────────────────────────────┘
│ Bearer JWT
┌──────────────────────────▼──────────────────────────────┐
│ FastAPI — Policy Enforcement Point │
│ /zt/* (Zero Trust) │ /rbac/* (Línea base) │
│ RBAC + ABAC + Horario │ RBAC + JWT (sin ABAC) │
└────────────┬────────────┴────────────┬──────────────────┘
│ │
┌────────────▼─────────┐ ┌────────────▼──────────────────┐
│ HashiCorp Vault 1.15 │ │ PostgreSQL 16 (AES-256) │
│ Secretos · TLS · TTL │ │ Datos HL7 FHIR sintéticos │
└──────────────────────┘ └───────────────────────────────┘
│
┌────────────▼──────────────────────────────────────────┐
│ Wazuh 4.7 + ELK Stack 8.x — Auditoría SIEM │
│ Detección de anomalías · Logs inmutables · Alertas │
└────────────────────────────────────────────────────────┘
│
┌────────────▼──────────────────────────────────────────┐
│ AWS Free Tier — Infraestructura (Terraform) │
│ VPC · Subredes · Security Groups · S3 cifrado │
└────────────────────────────────────────────────────────┘


---

## Stack Tecnológico

| Categoría | Tecnología | Versión |
|-----------|-----------|---------|
| Infraestructura Cloud | AWS Free Tier | 2024 |
| Infra como Código | Terraform | 1.6+ |
| Gestión de Identidades | Keycloak | 23.0.7 |
| Gestión de Secretos | HashiCorp Vault | 1.15 |
| Backend API | FastAPI (Python) | 0.104+ |
| Base de Datos | PostgreSQL | 16 |
| Estándar Clínico | HL7 FHIR | R5 |
| Monitoreo y Auditoría | Wazuh + ELK Stack | 4.7 / 8.x |
| Pruebas de Seguridad | OWASP ZAP, Nmap | 2.14+ / 7.x |

---

## Estructura del Repositorio

zero-trust-hce/
├── terraform/
│ └── environments/
│ └── lab/
│ └── main.tf # Infraestructura AWS (VPC, subredes, S3)
├── docker/
│ └── docker-compose.yml # Stack completo de servicios
├── backend/
│ ├── main.py # FastAPI — endpoints ZT y RBAC
│ ├── Dockerfile
│ └── requirements.txt
├── scripts/
│ ├── experimento_estadistico.sh # Experimento con 30 repeticiones
│ ├── simular_ataques.sh # Simulación de los 4 escenarios
│ └── analisis_resultados.py # Análisis estadístico comparativo
├── dashboard/
│ └── index.html # Panel de verificación interactivo
├── logs/
│ └── experimento/ # Resultados CSV del experimento
└── README.md


---

## Despliegue Rápido

### Requisitos previos
- Ubuntu 22.04 (EC2 t2.micro o superior)
- AWS CLI configurado con usuario IAM con permisos AdministratorAccess
- Docker, Docker Compose, Terraform instalados

```bash
# 1. Clonar el repositorio
git clone https://github.com/Se-basti-ann/zero-trust.git
cd zero-trust

# 2. Crear swap (necesario para t2.micro)
sudo fallocate -l 2G /swapfile && sudo chmod 600 /swapfile
sudo mkswap /swapfile && sudo swapon /swapfile

# 3. Desplegar infraestructura AWS
cd terraform/environments/lab
terraform init && terraform apply -auto-approve
terraform state list  # Verificar 12 recursos

# 4. Levantar servicios
cd ../../../docker
docker compose up -d
docker compose ps   # Verificar 6 contenedores en STATUS Up
```

### Configurar Keycloak (primera vez)

```bash
docker exec -it zt-keycloak bash

# Dentro del contenedor:
/opt/keycloak/bin/kcadm.sh config credentials \
  --server http://localhost:8080 --realm master \
  --user admin --password Admin2024!

# Crear realm, roles y usuarios
/opt/keycloak/bin/kcadm.sh create realms \
  -s realm=hce-zerotrust -s enabled=true \
  -s accessTokenLifespan=900

/opt/keycloak/bin/kcadm.sh create roles -r hce-zerotrust -s name=medico
/opt/keycloak/bin/kcadm.sh create roles -r hce-zerotrust -s name=enfermero
/opt/keycloak/bin/kcadm.sh create roles -r hce-zerotrust -s name=administrador

# Crear usuarios y asignar roles
/opt/keycloak/bin/kcadm.sh create users -r hce-zerotrust \
  -s username=dr.garcia -s enabled=true
/opt/keycloak/bin/kcadm.sh set-password -r hce-zerotrust \
  --username dr.garcia --new-password Medico2024!
/opt/keycloak/bin/kcadm.sh add-roles -r hce-zerotrust \
  --uusername dr.garcia --rolename medico

# Repetir para enf.lopez (Enfermero2024!) y admin.sistema (AdminSys2024!)

# Crear cliente OAuth2
/opt/keycloak/bin/kcadm.sh create clients -r hce-zerotrust \
  -s clientId=hce-api -s enabled=true \
  -s secret=hce-api-secret-2024 \
  -s directAccessGrantsEnabled=true \
  -s authorizationServicesEnabled=true \
  -s protocol=openid-connect
exit
```

### Verificar el sistema

```bash
# Keycloak
curl -s http://localhost:8080/realms/hce-zerotrust/.well-known/openid-configuration \
  | python3 -m json.tool | grep '"issuer"'

# Vault
curl -s http://localhost:8200/v1/sys/health | python3 -m json.tool

# FastAPI
curl -s http://localhost:8000/health | python3 -m json.tool
```

---

## Escenarios de Ataque y Resultados

### Obtener tokens de autenticación

```bash
TOKEN_MEDICO=$(curl -s -X POST \
  "http://localhost:8080/realms/hce-zerotrust/protocol/openid-connect/token" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "client_id=hce-api&client_secret=hce-api-secret-2024&username=dr.garcia&password=Medico2024!&grant_type=password" \
  | python3 -c "import sys,json; print(json.load(sys.stdin)['access_token'])")

TOKEN_ENFERMERO=$(curl -s -X POST \
  "http://localhost:8080/realms/hce-zerotrust/protocol/openid-connect/token" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "client_id=hce-api&client_secret=hce-api-secret-2024&username=enf.lopez&password=Enfermero2024!&grant_type=password" \
  | python3 -c "import sys,json; print(json.load(sys.stdin)['access_token'])")
```

### E1 — Robo de credenciales
```bash
# Credenciales incorrectas → invalid_grant
curl -s -X POST "http://localhost:8080/realms/hce-zerotrust/protocol/openid-connect/token" \
  -d "username=dr.garcia&password=CONTRASENA_ROBADA&grant_type=password&client_id=hce-api&client_secret=hce-api-secret-2024"

# Token falso → Token invalido
curl -s -H "Authorization: Bearer TOKEN_FALSO" http://localhost:8000/zt/pacientes/P001/hce
```

### E2 — Abuso de privilegios
```bash
# Enfermero intenta HCE completa → 403
curl -s -H "Authorization: Bearer $TOKEN_ENFERMERO" http://localhost:8000/zt/pacientes/P001/hce

# Enfermero intenta auditoría → 403
curl -s -H "Authorization: Bearer $TOKEN_ENFERMERO" http://localhost:8000/zt/auditoria
```

### E3 — Control ABAC (diferenciador ZT vs RBAC)
```bash
# ZT a las 2AM → 403 ABAC_BLOCKED
curl -s -H "Authorization: Bearer $TOKEN_MEDICO" \
     -H "X-Simulate-Hour: 2" http://localhost:8000/zt/pacientes/P001/hce

# RBAC a las 2AM → 200 (sin control contextual)
curl -s -H "Authorization: Bearer $TOKEN_MEDICO" \
     -H "X-Simulate-Hour: 2" http://localhost:8000/rbac/pacientes/P001/hce
```

### E4 — Movimiento lateral sin token
```bash
for i in $(seq 1 20); do
  curl -s -o /dev/null -w "Intento $i: %{http_code}\n" \
    http://localhost:8000/zt/pacientes/P00${i}/hce
done
# Resultado: 20/20 → HTTP 401
```

### Experimento estadístico (30 repeticiones)
```bash
bash scripts/experimento_estadistico.sh
python3 scripts/analisis_resultados.py
```

---

## Resultados Experimentales

| Escenario | ZT bloqueados | RBAC bloqueados | Diferenciador |
|-----------|-------------|----------------|---------------|
| E1 Credenciales incorrectas | ✅ 100% | ✅ 100% | MFA en producción |
| E2 Abuso privilegios (30 rep.) | ✅ 100% (30/30) | ✅ 100% (30/30) | Ambas tienen RBAC |
| E3 ABAC horario nocturno | ✅ 100% bloqueado | ❌ 0% bloqueado | **Control ABAC exclusivo ZT** |
| E4 Sin token (20 intentos) | ✅ 100% (20/20) | ✅ 100% (5/5) | Ambas tienen JWT |
| Cobertura auditoría | 100% + ABAC_BLOCKED | 100% (sin ctx) | Granularidad superior ZT |

**Resumen de eventos auditados:** 457 eventos totales · ZT: 214 · RBAC: 243

---

## Panel de Verificación Interactivo

Para demostrar el sistema en vivo al evaluador:

```bash
# Levantar el dashboard en el servidor
cd dashboard
python3 -m http.server 7000

# Abrir en navegador: http://IP_SERVIDOR:7000
# (requiere abrir puerto 7000 en el security group de AWS)
```

El dashboard permite ejecutar todas las pruebas de control de acceso en tiempo real desde el navegador, visualizar los logs de auditoría y comparar los tiempos de respuesta entre arquitecturas.

---

## Verificación de Infraestructura

```bash
# Recursos Terraform desplegados
terraform state list

# Salida esperada:
# aws_internet_gateway.igw
# aws_route_table.public
# aws_route_table_association.public
# aws_s3_bucket.hce_backups          ← Cifrado AES-256
# aws_s3_bucket_public_access_block.hce_block
# aws_s3_bucket_server_side_encryption_configuration.hce_enc
# aws_security_group.private_sg
# aws_security_group.public_sg
# aws_subnet.private
# aws_subnet.public
# aws_vpc.zt_vpc
# random_id.suffix
```

---

## Marco Normativo

Los controles implementados satisfacen simultáneamente:

| Control | HIPAA | RGPD | Ley 1581 | Res. 866/2021 |
|---------|-------|------|----------|---------------|
| MFA (Keycloak) | 164.312(d) | Art. 32.1(b) | Art. 17 | Art. 8 |
| RBAC + ABAC | 164.312(a)(1) | Art. 25 | Art. 4 | Art. 6 |
| Cifrado AES-256 | 164.312(a)(2) | Art. 32.1(a) | Art. 17 | Art. 9 |
| Auditoría (Wazuh) | 164.312(b) | Art. 30 | Art. 18 | Art. 10 |
| Gestión secretos (Vault) | 164.312(a)(2) | Art. 32.1(b) | Art. 17 | Art. 8 |

---

## Destruir el entorno

```bash
# Detener contenedores
cd docker && docker compose down -v

# Destruir infraestructura AWS
cd terraform/environments/lab
terraform destroy -auto-approve
```

---

## Limitaciones conocidas

- Keycloak en modo `start-dev` permite `direct grant` sin MFA para pruebas automatizadas. En producción el flujo del navegador fuerza MFA.
- El entorno opera sobre datos sintéticos HL7 FHIR; no se utilizan datos reales de pacientes.
- El control ABAC de horario se demuestra mediante el header `X-Simulate-Hour` para reproducibilidad en cualquier momento del día.

---

## Licencia

MIT — libre para uso académico y adaptación por organizaciones de salud.

---

*Trabajo Fin de Máster — Università Telematica e-Campus — Ciberseguridad 2025-2026*
