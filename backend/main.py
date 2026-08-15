from fastapi import FastAPI, Depends, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from jose import JWTError, jwt
import httpx, json
from datetime import datetime, timezone, timedelta

app = FastAPI(title="HCE Zero Trust API", version="2.0.0")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])

KEYCLOAK_URL = "http://keycloak:8080"
REALM = "hce-zerotrust"
JWKS_URL = f"{KEYCLOAK_URL}/realms/{REALM}/protocol/openid-connect/certs"
AUDIT_LOG = "/logs/hce_audit.log"
RBAC_LOG  = "/logs/rbac_audit.log"
_jwks_cache = None

async def get_jwks():
    global _jwks_cache
    if _jwks_cache is None:
        async with httpx.AsyncClient() as client:
            _jwks_cache = (await client.get(JWKS_URL)).json()
    return _jwks_cache

async def verify_token(request: Request) -> dict:
    auth = request.headers.get("Authorization","")
    if not auth.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Token no proporcionado")
    token = auth.split(" ")[1]
    try:
        jwks = await get_jwks()
        kid = jwt.get_unverified_header(token).get("kid")
        key = next((k for k in jwks.get("keys",[]) if k.get("kid")==kid), None)
        if not key:
            raise HTTPException(status_code=401, detail="Clave publica no encontrada")
        return jwt.decode(token, key, algorithms=["RS256"], options={"verify_aud":False})
    except JWTError as e:
        raise HTTPException(status_code=401, detail=f"Token invalido: {e}")

def get_role(payload):
    roles = payload.get("realm_access",{}).get("roles",[])
    for r in ["medico","enfermero","administrador"]:
        if r in roles: return r
    return "sin_rol"

def check_abac_horario(request: Request) -> bool:
    # Permite simular hora nocturna via header X-Simulate-Hour para demos
    sim = request.headers.get("X-Simulate-Hour")
    if sim is not None:
        try:
            hour = int(sim)
            return not (hour >= 23 or hour < 6)
        except: pass
    col = timezone(timedelta(hours=-5))
    hour = datetime.now(col).hour
    return not (hour >= 23 or hour < 6)

def log_event(event_type, username, resource, success, detail="", arch="ZT"):
    entry = {"timestamp": datetime.utcnow().isoformat(), "architecture": arch,
             "event_type": event_type, "username": username,
             "resource": resource, "success": success, "detail": detail}
    line = f"[AUDIT][{arch}] {json.dumps(entry)}"
    print(line, flush=True)
    try:
        with open(AUDIT_LOG if arch=="ZT" else RBAC_LOG, "a") as f:
            f.write(line+"\n")
    except: pass

@app.get("/health")
async def health():
    return {"status":"ok","version":"2.0.0","architectures":["ZT (/zt/)","RBAC (/rbac/)"]}

# ══ ZERO TRUST ══
@app.get("/zt/pacientes")
async def zt_pacientes(request: Request, payload: dict = Depends(verify_token)):
    u, role = payload.get("preferred_username"), get_role(payload)
    if role not in ["medico","enfermero"]:
        log_event("ACCESS_DENIED",u,"/zt/pacientes",False,f"Rol '{role}' no autorizado","ZT")
        raise HTTPException(status_code=403, detail="Acceso denegado: rol insuficiente")
    if not check_abac_horario(request):
        log_event("ABAC_BLOCKED",u,"/zt/pacientes",False,"Fuera de horario Colombia","ZT")
        raise HTTPException(status_code=403, detail="Acceso denegado: fuera de horario permitido (ZT-ABAC)")
    log_event("ACCESS_GRANTED",u,"/zt/pacientes",True,f"Rol '{role}' autorizado","ZT")
    return {"architecture":"ZT","total":3,"resources":_pacientes()}

@app.get("/zt/pacientes/{pid}/hce")
async def zt_hce(pid: str, request: Request, payload: dict = Depends(verify_token)):
    u, role = payload.get("preferred_username"), get_role(payload)
    if role != "medico":
        log_event("ACCESS_DENIED",u,f"/zt/pacientes/{pid}/hce",False,f"Rol '{role}' intento acceder a HCE","ZT")
        raise HTTPException(status_code=403, detail="Acceso denegado: solo medicos")
    if not check_abac_horario(request):
        log_event("ABAC_BLOCKED",u,f"/zt/pacientes/{pid}/hce",False,"Fuera de horario Colombia","ZT")
        raise HTTPException(status_code=403, detail="Acceso denegado: fuera de horario permitido (ZT-ABAC)")
    log_event("HCE_ACCESS",u,f"/zt/pacientes/{pid}/hce",True,"HCE autorizada","ZT")
    return {"architecture":"ZT","patient_id":pid,"records":_hce_records()}

@app.get("/zt/auditoria")
async def zt_auditoria(request: Request, payload: dict = Depends(verify_token)):
    u, role = payload.get("preferred_username"), get_role(payload)
    if role != "administrador":
        log_event("ACCESS_DENIED",u,"/zt/auditoria",False,f"Rol '{role}' no autorizado","ZT")
        raise HTTPException(status_code=403, detail="Acceso denegado: solo administradores")
    log_event("AUDIT_ACCESS",u,"/zt/auditoria",True,"Auditoria autorizada","ZT")
    return {"architecture":"ZT","authorized_user":u,"role":role}

@app.post("/zt/pacientes/{pid}/observacion")
async def zt_obs(pid: str, request: Request, payload: dict = Depends(verify_token)):
    u, role = payload.get("preferred_username"), get_role(payload)
    if role not in ["medico","enfermero"]:
        log_event("ACCESS_DENIED",u,f"/zt/pacientes/{pid}/observacion",False,f"Rol '{role}'","ZT")
        raise HTTPException(status_code=403, detail="Acceso denegado")
    body = await request.json()
    log_event("OBSERVATION_CREATED",u,f"/zt/pacientes/{pid}/observacion",True,f"Obs: {body.get('code','')}","ZT")
    return {"architecture":"ZT","status":"created","recorded_by":u}

# ══ RBAC BASE ══
@app.get("/rbac/pacientes")
async def rbac_pacientes(request: Request, payload: dict = Depends(verify_token)):
    u, role = payload.get("preferred_username"), get_role(payload)
    if role not in ["medico","enfermero"]:
        log_event("ACCESS_DENIED",u,"/rbac/pacientes",False,f"Rol '{role}'","RBAC")
        raise HTTPException(status_code=403, detail="Acceso denegado: rol insuficiente")
    # SIN ABAC: acceso válido las 24h si el rol es correcto
    log_event("ACCESS_GRANTED",u,"/rbac/pacientes",True,f"Rol '{role}' - sin control contextual","RBAC")
    return {"architecture":"RBAC","total":3,"resources":_pacientes()}

@app.get("/rbac/pacientes/{pid}/hce")
async def rbac_hce(pid: str, request: Request, payload: dict = Depends(verify_token)):
    u, role = payload.get("preferred_username"), get_role(payload)
    if role != "medico":
        log_event("ACCESS_DENIED",u,f"/rbac/pacientes/{pid}/hce",False,f"Rol '{role}'","RBAC")
        raise HTTPException(status_code=403, detail="Acceso denegado: solo medicos")
    log_event("HCE_ACCESS",u,f"/rbac/pacientes/{pid}/hce",True,"HCE sin control contextual","RBAC")
    return {"architecture":"RBAC","patient_id":pid,"records":_hce_records()}

@app.get("/rbac/auditoria")
async def rbac_auditoria(request: Request, payload: dict = Depends(verify_token)):
    u, role = payload.get("preferred_username"), get_role(payload)
    if role != "administrador":
        log_event("ACCESS_DENIED",u,"/rbac/auditoria",False,f"Rol '{role}'","RBAC")
        raise HTTPException(status_code=403, detail="Acceso denegado: solo administradores")
    log_event("AUDIT_ACCESS",u,"/rbac/auditoria",True,"Auditoria autorizada","RBAC")
    return {"architecture":"RBAC","authorized_user":u,"role":role}

@app.post("/rbac/pacientes/{pid}/observacion")
async def rbac_obs(pid: str, request: Request, payload: dict = Depends(verify_token)):
    u, role = payload.get("preferred_username"), get_role(payload)
    if role not in ["medico","enfermero"]:
        log_event("ACCESS_DENIED",u,f"/rbac/pacientes/{pid}/observacion",False,f"Rol '{role}'","RBAC")
        raise HTTPException(status_code=403, detail="Acceso denegado")
    body = await request.json()
    log_event("OBSERVATION_CREATED",u,f"/rbac/pacientes/{pid}/observacion",True,f"Obs: {body.get('code','')}","RBAC")
    return {"architecture":"RBAC","status":"created","recorded_by":u}

def _pacientes():
    return [
        {"resourceType":"Patient","id":"P001","name":[{"family":"Martinez","given":["Juan"]}],"birthDate":"1985-03-15","gender":"male"},
        {"resourceType":"Patient","id":"P002","name":[{"family":"Rodriguez","given":["Ana"]}],"birthDate":"1990-07-22","gender":"female"},
        {"resourceType":"Patient","id":"P003","name":[{"family":"Lopez","given":["Pedro"]}],"birthDate":"1978-11-08","gender":"male"},
    ]

def _hce_records():
    return [
        {"resourceType":"Observation","id":"OBS001","code":"blood-pressure","value":"120/80 mmHg","date":"2024-01-15"},
        {"resourceType":"MedicationRequest","id":"MED001","medication":"Metformina 500mg","frequency":"2 veces al dia","date":"2024-01-10"},
        {"resourceType":"DiagnosticReport","id":"DIAG001","conclusion":"Diabetes tipo 2 controlada","date":"2024-01-15"},
    ]
