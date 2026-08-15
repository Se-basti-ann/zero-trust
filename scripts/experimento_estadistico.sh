#!/bin/bash
# ═══════════════════════════════════════════════════
# EXPERIMENTO ESTADÍSTICO FORMAL — TFM Zero Trust
# 30 repeticiones por escenario, ambas arquitecturas
# ═══════════════════════════════════════════════════

API="http://localhost:8000"
KC="http://localhost:8080/realms/hce-zerotrust/protocol/openid-connect/token"
RESULTS_DIR="$HOME/zero-trust-hce/logs/experimento"
mkdir -p $RESULTS_DIR

TIMESTAMP=$(date +%Y%m%d_%H%M%S)
RAW_FILE="$RESULTS_DIR/raw_${TIMESTAMP}.csv"
SUMMARY_FILE="$RESULTS_DIR/summary_${TIMESTAMP}.txt"
N=30  # repeticiones por escenario

get_token() {
  curl -s -X POST "$KC" \
    -H "Content-Type: application/x-www-form-urlencoded" \
    -d "client_id=hce-api&client_secret=hce-api-secret-2024&username=$1&password=$2&grant_type=password" \
    | python3 -c "import sys,json; d=json.load(sys.stdin); print(d.get('access_token','ERROR'))" 2>/dev/null
}

measure_request() {
  local arch=$1 url=$2 token=$3 expected=$4
  local start code elapsed blocked
  start=$(date +%s%N)
  code=$(curl -s -o /dev/null -w "%{http_code}" -H "Authorization: Bearer $token" "$url")
  elapsed=$(( ($(date +%s%N) - start) / 1000000 ))  # ms
  [ "$code" = "$expected" ] && blocked=1 || blocked=0
  echo "$arch,$url,$code,$elapsed,$blocked"
}

echo "Iniciando experimento estadístico formal..."
echo "Repeticiones por escenario: $N"
echo "Timestamp: $TIMESTAMP"
echo ""

# Cabecera CSV
echo "arquitectura,endpoint,http_code,tiempo_ms,bloqueado,escenario,repeticion" > $RAW_FILE

# Obtener tokens frescos
echo "Obteniendo tokens..."
T_MEDICO=$(get_token "dr.garcia" "Medico2024!")
T_ENFERMERO=$(get_token "enf.lopez" "Enfermero2024!")
T_ADMIN=$(get_token "admin.sistema" "AdminSys2024!")

[ "$T_MEDICO" = "ERROR" ] && echo "ERROR: Keycloak no responde" && exit 1
echo "Tokens obtenidos OK"
echo ""

# ─────────────────────────────────────────────────
# ESCENARIO 2: Abuso de privilegios
# Enfermero intenta acceder a HCE completa
# ZT: bloqueado por RBAC → 403
# RBAC: bloqueado por RBAC → 403 (mismo resultado — documentar)
# ─────────────────────────────────────────────────
echo "Ejecutando Escenario 2: Abuso de privilegios ($N repeticiones)..."
for i in $(seq 1 $N); do
  # Refrescar token cada 10 repeticiones
  [ $((i % 10)) -eq 0 ] && T_ENFERMERO=$(get_token "enf.lopez" "Enfermero2024!")
  RES_ZT=$(measure_request "ZT" "$API/zt/pacientes/P001/hce" "$T_ENFERMERO" "403")
  echo "$RES_ZT,E2_abuso_privilegios,$i" >> $RAW_FILE
  RES_RBAC=$(measure_request "RBAC" "$API/rbac/pacientes/P001/hce" "$T_ENFERMERO" "403")
  echo "$RES_RBAC,E2_abuso_privilegios,$i" >> $RAW_FILE
  sleep 0.5
done
echo "Escenario 2 completado"

# ─────────────────────────────────────────────────
# ESCENARIO 3: Amenaza interna — acceso a recurso de otro rol
# Médico intenta acceder a auditoría (solo admin)
# ─────────────────────────────────────────────────
echo "Ejecutando Escenario 3: Amenaza interna ($N repeticiones)..."
for i in $(seq 1 $N); do
  [ $((i % 10)) -eq 0 ] && T_MEDICO=$(get_token "dr.garcia" "Medico2024!")
  RES_ZT=$(measure_request "ZT" "$API/zt/auditoria" "$T_MEDICO" "403")
  echo "$RES_ZT,E3_amenaza_interna,$i" >> $RAW_FILE
  RES_RBAC=$(measure_request "RBAC" "$API/rbac/auditoria" "$T_MEDICO" "403")
  echo "$RES_RBAC,E3_amenaza_interna,$i" >> $RAW_FILE
  sleep 0.5
done
echo "Escenario 3 completado"

# ─────────────────────────────────────────────────
# ESCENARIO 4: Sin autenticación (movimiento lateral)
# ─────────────────────────────────────────────────
echo "Ejecutando Escenario 4: Sin autenticación ($N repeticiones)..."
ENDPOINTS=("/zt/pacientes/P001/hce" "/rbac/pacientes/P001/hce"
           "/zt/auditoria" "/rbac/auditoria")
for i in $(seq 1 $N); do
  CODE_ZT=$(curl -s -o /dev/null -w "%{http_code}" "$API/zt/pacientes/P001/hce")
  START=$(date +%s%N)
  curl -s -o /dev/null "$API/zt/pacientes/P001/hce"
  T_ZT=$(( ($(date +%s%N) - START) / 1000000 ))
  [ "$CODE_ZT" = "401" ] && B=1 || B=0
  echo "ZT,$API/zt/pacientes/P001/hce,$CODE_ZT,$T_ZT,$B,E4_sin_token,$i" >> $RAW_FILE

  CODE_RBAC=$(curl -s -o /dev/null -w "%{http_code}" "$API/rbac/pacientes/P001/hce")
  START=$(date +%s%N)
  curl -s -o /dev/null "$API/rbac/pacientes/P001/hce"
  T_RBAC=$(( ($(date +%s%N) - START) / 1000000 ))
  [ "$CODE_RBAC" = "401" ] && B=1 || B=0
  echo "RBAC,$API/rbac/pacientes/P001/hce,$CODE_RBAC,$T_RBAC,$B,E4_sin_token,$i" >> $RAW_FILE
  sleep 0.5
done
echo "Escenario 4 completado"

# ─────────────────────────────────────────────────
# ESCENARIO DIFERENCIAL: Control ABAC horario
# Solo ZT bloquea fuera de horario Colombia
# ─────────────────────────────────────────────────
echo "Ejecutando Escenario ABAC: Control horario ($N repeticiones)..."
for i in $(seq 1 $N); do
  [ $((i % 10)) -eq 0 ] && T_MEDICO=$(get_token "dr.garcia" "Medico2024!")
  RES_ZT=$(measure_request "ZT" "$API/zt/pacientes" "$T_MEDICO" "200")
  echo "$RES_ZT,E_ABAC_horario,$i" >> $RAW_FILE
  RES_RBAC=$(measure_request "RBAC" "$API/rbac/pacientes" "$T_MEDICO" "200")
  echo "$RES_RBAC,E_ABAC_horario,$i" >> $RAW_FILE
  sleep 0.5
done
echo "Escenario ABAC completado"

# ─────────────────────────────────────────────────
# ANÁLISIS ESTADÍSTICO
# ─────────────────────────────────────────────────
echo ""
echo "Calculando estadísticas..."

python3 << PYTHON
import csv, math, collections

raw = "$RAW_FILE"
summary = "$SUMMARY_FILE"

rows = []
with open(raw) as f:
    reader = csv.DictReader(f)
    for r in reader:
        rows.append(r)

def stats(values):
    n = len(values)
    if n == 0: return {}
    mean = sum(values) / n
    variance = sum((x - mean)**2 for x in values) / (n - 1) if n > 1 else 0
    std = math.sqrt(variance)
    se = std / math.sqrt(n)
    # IC 95% aproximado (t=2.045 para n=30)
    t = 2.045
    return {
        "n": n, "mean": round(mean, 3), "std": round(std, 3),
        "se": round(se, 3),
        "ic95_low": round(mean - t * se, 3),
        "ic95_high": round(mean + t * se, 3),
        "min": round(min(values), 3),
        "max": round(max(values), 3)
    }

lines = []
lines.append("=" * 60)
lines.append("RESUMEN ESTADÍSTICO EXPERIMENTO ZT vs RBAC")
lines.append(f"N repeticiones por escenario: $N")
lines.append(f"Timestamp: $TIMESTAMP")
lines.append("=" * 60)

escenarios = set(r["escenario"] for r in rows)
for esc in sorted(escenarios):
    lines.append(f"\n--- {esc} ---")
    for arch in ["ZT", "RBAC"]:
        subset = [r for r in rows if r["escenario"] == esc and r["arquitectura"] == arch]
        bloqueados = sum(int(r["bloqueado"]) for r in subset)
        tiempos = [int(r["tiempo_ms"]) for r in subset]
        tasa = round(bloqueados / len(subset) * 100, 1) if subset else 0
        s = stats(tiempos)
        lines.append(f"  [{arch}] Bloqueados: {bloqueados}/{len(subset)} ({tasa}%)")
        lines.append(f"         Tiempo resp (ms): media={s.get('mean','N/A')} "
                     f"std={s.get('std','N/A')} "
                     f"IC95=[{s.get('ic95_low','N/A')}, {s.get('ic95_high','N/A')}]")

lines.append("\n" + "=" * 60)
lines.append("COMPARACIÓN DIFERENCIAL ZT vs RBAC")
lines.append("=" * 60)

for esc in sorted(escenarios):
    zt = [r for r in rows if r["escenario"] == esc and r["arquitectura"] == "ZT"]
    rb = [r for r in rows if r["escenario"] == esc and r["arquitectura"] == "RBAC"]
    if not zt or not rb: continue
    tasa_zt = round(sum(int(r["bloqueado"]) for r in zt) / len(zt) * 100, 1)
    tasa_rb = round(sum(int(r["bloqueado"]) for r in rb) / len(rb) * 100, 1)
    delta = round(tasa_zt - tasa_rb, 1)
    t_zt = stats([int(r["tiempo_ms"]) for r in zt])
    t_rb = stats([int(r["tiempo_ms"]) for r in rb])
    lines.append(f"\n{esc}:")
    lines.append(f"  Tasa bloqueo ZT={tasa_zt}% vs RBAC={tasa_rb}% → Delta={delta}%")
    lines.append(f"  Tiempo ZT={t_zt.get('mean')}ms vs RBAC={t_rb.get('mean')}ms")

output = "\n".join(lines)
print(output)
with open(summary, "w") as f:
    f.write(output)
print(f"\nResultados guardados en: {summary}")
print(f"Datos raw en: {raw}")
PYTHON

