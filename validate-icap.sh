#!/bin/bash
# =============================================================================
# validate-icap.sh
# Validación funcional de MetaDefender ICAP Server
# Tests: EICAR (bloqueo), PDF limpio (CDR), latencia, conectividad
#
# Uso: bash validate-icap.sh [ICAP_IP] [ICAP_PORT]
# Ejemplo: bash validate-icap.sh 192.168.5.57 1344
#
# Requiere: c-icap-client (sudo dnf install -y c-icap)
# =============================================================================

set -euo pipefail

# Configuración
ICAP_IP="${1:-127.0.0.1}"
ICAP_PORT="${2:-1344}"
ICAP_SERVICE="mdicapsrv"
TEST_CLIENT_IP="10.10.10.10"
TEST_DIR="/tmp/icap-validation-$$"
RESULTS_FILE="/tmp/icap-validation-results-$(date +%Y%m%d-%H%M%S).txt"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
NC='\033[0m'

PASS=0
FAIL=0
WARN=0

log_ok()      { echo -e "${GREEN}  ✅ PASS${NC}  $1" | tee -a "$RESULTS_FILE"; ((PASS++)); }
log_fail()    { echo -e "${RED}  ❌ FAIL${NC}  $1" | tee -a "$RESULTS_FILE"; ((FAIL++)); }
log_warn()    { echo -e "${YELLOW}  ⚠️  WARN${NC}  $1" | tee -a "$RESULTS_FILE"; ((WARN++)); }
log_info()    { echo -e "${BLUE}  ℹ️  INFO${NC}  $1" | tee -a "$RESULTS_FILE"; }
log_metric()  { echo -e "${CYAN}  📊 METRIC${NC} $1" | tee -a "$RESULTS_FILE"; }
section()     { echo -e "\n${BLUE}══════════════════════════════════════${NC}" | tee -a "$RESULTS_FILE"
                echo -e "${BLUE}  $1${NC}" | tee -a "$RESULTS_FILE"
                echo -e "${BLUE}══════════════════════════════════════${NC}" | tee -a "$RESULTS_FILE"; }

# Verificar dependencias
if ! command -v c-icap-client &>/dev/null; then
    echo -e "${RED}ERROR: c-icap-client no instalado${NC}"
    echo "Instalar con: sudo dnf install -y c-icap"
    exit 1
fi

# Crear directorio temporal
mkdir -p "$TEST_DIR"
trap "rm -rf $TEST_DIR" EXIT

echo "" | tee "$RESULTS_FILE"
echo -e "${CYAN}╔══════════════════════════════════════════════════╗${NC}" | tee -a "$RESULTS_FILE"
echo -e "${CYAN}║   MetaDefender ICAP Server — Validación Funcional ║${NC}" | tee -a "$RESULTS_FILE"
echo -e "${CYAN}╚══════════════════════════════════════════════════╝${NC}" | tee -a "$RESULTS_FILE"
echo "" | tee -a "$RESULTS_FILE"
log_info "ICAP Server:  $ICAP_IP:$ICAP_PORT"
log_info "Servicio:     $ICAP_SERVICE"
log_info "Fecha:        $(date)"
log_info "Resultados:   $RESULTS_FILE"

# =============================================================================
section "1. CONECTIVIDAD BÁSICA"
# =============================================================================

# Puerto ICAP
if timeout 5 bash -c "echo > /dev/tcp/$ICAP_IP/$ICAP_PORT" 2>/dev/null; then
    log_ok "Puerto $ICAP_PORT accesible en $ICAP_IP"
else
    log_fail "Puerto $ICAP_PORT NO accesible en $ICAP_IP — verificar firewall y servicio"
    echo -e "\n${RED}Abortando: sin conectividad ICAP${NC}"
    exit 1
fi

# Puerto Management UI
if curl -s --max-time 5 "http://$ICAP_IP:8048" -o /dev/null; then
    log_ok "Management UI accesible en http://$ICAP_IP:8048"
else
    log_warn "Management UI no accesible en http://$ICAP_IP:8048"
fi

# OPTIONS ICAP
log_info "Verificando OPTIONS ICAP..."
OPTIONS_RESULT=$(c-icap-client -i "$ICAP_IP" -p "$ICAP_PORT" -s "$ICAP_SERVICE" \
    -method OPTIONS 2>&1 || true)
if echo "$OPTIONS_RESULT" | grep -q "ICAP/1.0 200"; then
    log_ok "OPTIONS ICAP responde correctamente"
else
    log_warn "OPTIONS ICAP respuesta inesperada"
fi

# =============================================================================
section "2. TEST EICAR — DEBE SER BLOQUEADO"
# =============================================================================

# Crear fichero EICAR
EICAR_FILE="$TEST_DIR/eicar.txt"
echo 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*' > "$EICAR_FILE"

log_info "Enviando EICAR a ICAP..."
EICAR_START=$(date +%s%N)
EICAR_RESULT=$(c-icap-client \
    -f "$EICAR_FILE" \
    -req "/upload/eicar.txt" \
    -x "X-Client-IP:$TEST_CLIENT_IP" \
    -i "$ICAP_IP" \
    -p "$ICAP_PORT" \
    -s "$ICAP_SERVICE" \
    2>&1 || true)
EICAR_END=$(date +%s%N)
EICAR_MS=$(( (EICAR_END - EICAR_START) / 1000000 ))

# Verificar bloqueo
if echo "$EICAR_RESULT" | grep -q "X-Response-Info: Blocked\|X-Response-Info: blocked"; then
    log_ok "EICAR BLOQUEADO correctamente"
    log_metric "Latencia EICAR: ${EICAR_MS}ms"

    # Extraer detalles
    if echo "$EICAR_RESULT" | grep -q "X-Infection-Found"; then
        THREAT=$(echo "$EICAR_RESULT" | grep "X-Infection-Found" | grep -oP "Threat=\K[^;]+" || echo "desconocido")
        log_ok "Amenaza detectada: $THREAT"
    fi
    if echo "$EICAR_RESULT" | grep -q "HTTP/1.0 403\|HTTP/1.1 403"; then
        log_ok "HTTP 403 Forbidden retornado al cliente"
    fi
    if echo "$EICAR_RESULT" | grep -q "X-ICAP-Profile: ICAP Deep CDR"; then
        log_ok "Workflow ICAP Deep CDR aplicado"
    fi
else
    log_fail "EICAR NO fue bloqueado — revisar configuración del workflow"
    log_info "Respuesta recibida:"
    echo "$EICAR_RESULT" | grep -E "ICAP/|X-Response|HTTP/" | sed 's/^/    /'
fi

# =============================================================================
section "3. TEST PDF LIMPIO — DEBE SER PERMITIDO CON CDR"
# =============================================================================

# Crear PDF mínimo
PDF_FILE="$TEST_DIR/test_clean.pdf"
cat > "$PDF_FILE" << 'PDFEOF'
%PDF-1.4
1 0 obj
<</Type/Catalog/Pages 2 0 R>>
endobj
2 0 obj
<</Type/Pages/Kids [3 0 R]/Count 1>>
endobj
3 0 obj
<</Type/Page/Parent 2 0 R/MediaBox [0 0 612 792]/Contents 4 0 R/Resources<</Font<</F1 5 0 R>>>>>>
endobj
4 0 obj
<</Length 46>>
stream
BT /F1 12 Tf 100 700 Td (ICAP Validation Test) Tj ET
endstream
endobj
5 0 obj
<</Type/Font/Subtype/Type1/BaseFont/Helvetica>>
endobj
xref
0 6
0000000000 65535 f
0000000010 00000 n
0000000058 00000 n
0000000113 00000 n
0000000235 00000 n
0000000337 00000 n
trailer
<</Size 6/Root 1 0 R>>
startxref
403
%%EOF
PDFEOF

log_info "Enviando PDF limpio a ICAP..."
PDF_START=$(date +%s%N)
PDF_RESULT=$(c-icap-client \
    -f "$PDF_FILE" \
    -req "/upload/documento.pdf" \
    -x "X-Client-IP:$TEST_CLIENT_IP" \
    -i "$ICAP_IP" \
    -p "$ICAP_PORT" \
    -s "$ICAP_SERVICE" \
    2>&1 || true)
PDF_END=$(date +%s%N)
PDF_MS=$(( (PDF_END - PDF_START) / 1000000 ))

# Verificar resultado
if echo "$PDF_RESULT" | grep -q "X-Response-Info: Allowed\|X-Response-Info: allowed"; then
    log_ok "PDF PERMITIDO correctamente"
    log_metric "Latencia PDF: ${PDF_MS}ms"

    if echo "$PDF_RESULT" | grep -q "sanitized_by_OPSWAT"; then
        log_ok "Deep CDR aplicado — fichero sanitizado y reconstruido"
        CDR_HASH=$(echo "$PDF_RESULT" | grep -oP "MetaDefender_\K[a-f0-9]+" | head -1 || echo "")
        [ -n "$CDR_HASH" ] && log_info "Hash CDR: $CDR_HASH"
    fi
    if echo "$PDF_RESULT" | grep -q "X-ICAP-Profile: ICAP Deep CDR"; then
        log_ok "Workflow ICAP Deep CDR aplicado"
    fi
elif echo "$PDF_RESULT" | grep -q "ICAP/1.0 204"; then
    log_ok "PDF sin modificaciones necesarias (204 No Content)"
    log_metric "Latencia PDF: ${PDF_MS}ms"
else
    log_fail "PDF no fue permitido — revisar workflow y configuración Core"
    log_info "Respuesta recibida:"
    echo "$PDF_RESULT" | grep -E "ICAP/|X-Response|HTTP/" | sed 's/^/    /'
fi

# =============================================================================
section "4. TEST TRUE FILE TYPE — MISMATCH"
# =============================================================================

# Crear fichero con extensión .jpg pero contenido de texto (mismatch)
FAKE_JPG="$TEST_DIR/fake_document.jpg"
echo "Este no es un fichero JPG real" > "$FAKE_JPG"

log_info "Enviando fake JPG (mismatch de tipo) a ICAP..."
FAKE_RESULT=$(c-icap-client \
    -f "$FAKE_JPG" \
    -req "/upload/foto.jpg" \
    -x "X-Client-IP:$TEST_CLIENT_IP" \
    -i "$ICAP_IP" \
    -p "$ICAP_PORT" \
    -s "$ICAP_SERVICE" \
    2>&1 || true)

if echo "$FAKE_RESULT" | grep -q "X-Response-Info: Blocked\|X-Response-Info: blocked"; then
    log_ok "True File Type mismatch BLOQUEADO correctamente"
elif echo "$FAKE_RESULT" | grep -q "X-Response-Info: Allowed"; then
    log_warn "Fake JPG fue PERMITIDO — verificar configuración True File Type en Core workflow"
    log_info "Nota: puede ser esperado si el workflow Core no tiene File Type Verification activo"
else
    log_warn "Resultado inesperado para fake JPG"
fi

# =============================================================================
section "5. MÉTRICAS DE LATENCIA"
# =============================================================================

log_info "Ejecutando 5 iteraciones para calcular percentiles..."

LATENCIES=()
for i in $(seq 1 5); do
    START=$(date +%s%N)
    c-icap-client \
        -f "$PDF_FILE" \
        -req "/upload/test_latency_$i.pdf" \
        -x "X-Client-IP:$TEST_CLIENT_IP" \
        -i "$ICAP_IP" \
        -p "$ICAP_PORT" \
        -s "$ICAP_SERVICE" \
        2>/dev/null || true
    END=$(date +%s%N)
    MS=$(( (END - START) / 1000000 ))
    LATENCIES+=($MS)
    echo -n "  Iteración $i: ${MS}ms "
done
echo ""

# Calcular min, max, avg
MIN=$(printf '%s\n' "${LATENCIES[@]}" | sort -n | head -1)
MAX=$(printf '%s\n' "${LATENCIES[@]}" | sort -n | tail -1)
SUM=0
for L in "${LATENCIES[@]}"; do SUM=$((SUM + L)); done
AVG=$((SUM / ${#LATENCIES[@]}))

log_metric "Latencia MIN: ${MIN}ms"
log_metric "Latencia MAX: ${MAX}ms"
log_metric "Latencia AVG: ${AVG}ms"

# Umbral de PoC: 2000ms
THRESHOLD=2000
if [ "$MAX" -lt "$THRESHOLD" ]; then
    log_ok "Latencia MAX (${MAX}ms) dentro del umbral PoC (${THRESHOLD}ms)"
else
    log_warn "Latencia MAX (${MAX}ms) supera el umbral PoC (${THRESHOLD}ms)"
fi

# =============================================================================
section "6. ESTADO DEL SERVICIO"
# =============================================================================

if systemctl is-active mdicapsrv &>/dev/null; then
    log_ok "mdicapsrv activo"
    MEM=$(systemctl show mdicapsrv --property=MemoryCurrent --value 2>/dev/null | \
          awk '{printf "%.0f MB", $1/1024/1024}' 2>/dev/null || echo "N/A")
    log_metric "Memoria mdicapsrv: $MEM"
fi

if systemctl is-active mdicapsrv-pg &>/dev/null; then
    log_ok "mdicapsrv-pg (PostgreSQL) activo"
fi

log_info "SELinux: $(getenforce)"

# =============================================================================
section "RESUMEN VALIDACIÓN"
# =============================================================================

TOTAL=$((PASS + FAIL + WARN))
echo "" | tee -a "$RESULTS_FILE"
echo -e "  Tests ejecutados: $TOTAL" | tee -a "$RESULTS_FILE"
echo -e "  ${GREEN}✅ Passed: $PASS${NC}" | tee -a "$RESULTS_FILE"
echo -e "  ${YELLOW}⚠️  Warnings: $WARN${NC}" | tee -a "$RESULTS_FILE"
echo -e "  ${RED}❌ Failed: $FAIL${NC}" | tee -a "$RESULTS_FILE"
echo "" | tee -a "$RESULTS_FILE"

if [ "$FAIL" -gt 0 ]; then
    echo -e "${RED}  ❌ Validación FALLIDA — revisar configuración${NC}" | tee -a "$RESULTS_FILE"
    exit 1
elif [ "$WARN" -gt 0 ]; then
    echo -e "${YELLOW}  ⚠️  Validación completada con advertencias${NC}" | tee -a "$RESULTS_FILE"
else
    echo -e "${GREEN}  ✅ Validación completamente exitosa${NC}" | tee -a "$RESULTS_FILE"
fi

echo "" | tee -a "$RESULTS_FILE"
log_info "Resultados guardados en: $RESULTS_FILE"
