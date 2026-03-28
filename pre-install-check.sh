#!/bin/bash
# =============================================================================
# pre-install-check.sh
# Verificación de prerrequisitos para MetaDefender ICAP Server en RHEL 9
#
# Uso: sudo bash pre-install-check.sh
# =============================================================================

set -euo pipefail

# Colores
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

PASS=0
WARN=0
FAIL=0

log_ok()   { echo -e "${GREEN}  ✅ OK${NC}    $1"; ((PASS++)); }
log_warn() { echo -e "${YELLOW}  ⚠️  WARN${NC}   $1"; ((WARN++)); }
log_fail() { echo -e "${RED}  ❌ FAIL${NC}   $1"; ((FAIL++)); }
log_info() { echo -e "${BLUE}  ℹ️  INFO${NC}   $1"; }
section()  { echo -e "\n${BLUE}══════════════════════════════════════${NC}"; \
             echo -e "${BLUE}  $1${NC}"; \
             echo -e "${BLUE}══════════════════════════════════════${NC}"; }

# =============================================================================
section "1. SISTEMA OPERATIVO"
# =============================================================================

# SO
if grep -q "Red Hat Enterprise Linux" /etc/redhat-release 2>/dev/null; then
    RHEL_VER=$(grep -oP '\d+\.\d+' /etc/redhat-release | head -1)
    RHEL_MAJOR=$(echo $RHEL_VER | cut -d. -f1)
    if [ "$RHEL_MAJOR" -ge 9 ]; then
        log_ok "RHEL $RHEL_VER detectado (mínimo RHEL 8 requerido)"
    else
        log_warn "RHEL $RHEL_VER — Se recomienda RHEL 9+"
    fi
else
    log_fail "No es RHEL. Distribución: $(cat /etc/redhat-release 2>/dev/null || echo 'Desconocida')"
fi

# Arquitectura
ARCH=$(uname -m)
if [ "$ARCH" = "x86_64" ]; then
    log_ok "Arquitectura x86_64"
else
    log_fail "Arquitectura $ARCH no soportada (requiere x86_64)"
fi

# Virtualización
VIRT=$(systemd-detect-virt 2>/dev/null || echo "unknown")
log_info "Plataforma de virtualización: $VIRT"

# =============================================================================
section "2. RECURSOS DEL SISTEMA"
# =============================================================================

# CPU
CPU_CORES=$(nproc)
if [ "$CPU_CORES" -ge 4 ]; then
    log_ok "CPU: $CPU_CORES cores (mínimo 4 requerido)"
elif [ "$CPU_CORES" -ge 2 ]; then
    log_warn "CPU: $CPU_CORES cores — Por debajo del recomendado (4 cores)"
else
    log_fail "CPU: $CPU_CORES core(s) — Insuficiente (mínimo 2)"
fi

# RAM
RAM_GB=$(awk '/MemTotal/ {printf "%.1f", $2/1024/1024}' /proc/meminfo)
RAM_INT=$(awk '/MemTotal/ {printf "%d", $2/1024/1024}' /proc/meminfo)
if [ "$RAM_INT" -ge 8 ]; then
    log_ok "RAM: ${RAM_GB}GB (recomendado 8GB+)"
elif [ "$RAM_INT" -ge 4 ]; then
    log_warn "RAM: ${RAM_GB}GB — Mínimo cumplido (recomendado 8GB)"
else
    log_fail "RAM: ${RAM_GB}GB — Insuficiente (mínimo 4GB)"
fi

# Disco
DISK_FREE_GB=$(df / --output=avail -BG | tail -1 | tr -d 'G')
if [ "$DISK_FREE_GB" -ge 40 ]; then
    log_ok "Disco libre: ${DISK_FREE_GB}GB en / (recomendado 40GB+)"
elif [ "$DISK_FREE_GB" -ge 20 ]; then
    log_warn "Disco libre: ${DISK_FREE_GB}GB en / — Mínimo cumplido (recomendado 40GB)"
else
    log_fail "Disco libre: ${DISK_FREE_GB}GB en / — Insuficiente (mínimo 20GB)"
fi

# =============================================================================
section "3. SUSCRIPCIÓN Y REPOSITORIOS RHEL"
# =============================================================================

# subscription-manager
if subscription-manager status 2>/dev/null | grep -q "Registered\|Simple Content Access\|Current"; then
    log_ok "Suscripción RHEL activa"
else
    log_warn "No se pudo verificar suscripción RHEL — verificar manualmente"
fi

# Repos BaseOS y AppStream
if dnf repolist 2>/dev/null | grep -q "baseos"; then
    log_ok "Repositorio BaseOS habilitado"
else
    log_fail "Repositorio BaseOS NO habilitado"
fi

if dnf repolist 2>/dev/null | grep -q "appstream"; then
    log_ok "Repositorio AppStream habilitado"
else
    log_fail "Repositorio AppStream NO habilitado"
fi

# EPEL
if dnf repolist 2>/dev/null | grep -q "epel"; then
    log_ok "Repositorio EPEL habilitado"
else
    log_warn "EPEL no habilitado — necesario para libev y luajit"
    log_info "Instalar con: sudo dnf install -y https://dl.fedoraproject.org/pub/epel/epel-release-latest-9.noarch.rpm"
fi

# =============================================================================
section "4. DEPENDENCIAS DEL RPM"
# =============================================================================

DEPS=("openssl-libs" "libcurl" "libxcrypt-compat" "libnsl" "libpq" "libev" "luajit" "libstdc++")
for dep in "${DEPS[@]}"; do
    if rpm -q "$dep" &>/dev/null; then
        VER=$(rpm -q --queryformat '%{VERSION}' "$dep")
        log_ok "$dep ($VER)"
    else
        log_warn "$dep no instalado"
    fi
done

# =============================================================================
section "5. FIREWALLD"
# =============================================================================

if systemctl is-active firewalld &>/dev/null; then
    log_ok "firewalld activo"
    for PORT in 1344 1345 8048; do
        if firewall-cmd --list-ports 2>/dev/null | grep -q "${PORT}/tcp"; then
            log_ok "Puerto ${PORT}/tcp abierto"
        else
            log_warn "Puerto ${PORT}/tcp NO abierto — abrir con: sudo firewall-cmd --permanent --add-port=${PORT}/tcp"
        fi
    done
else
    log_warn "firewalld no activo — verificar política de red"
fi

# =============================================================================
section "6. SELINUX"
# =============================================================================

SELINUX_STATUS=$(getenforce 2>/dev/null || echo "unknown")
log_info "SELinux modo: $SELINUX_STATUS"
if [ "$SELINUX_STATUS" = "Enforcing" ]; then
    log_warn "SELinux en Enforcing — cambiar temporalmente a Permissive durante instalación: sudo setenforce 0"
elif [ "$SELINUX_STATUS" = "Permissive" ]; then
    log_ok "SELinux en Permissive — correcto para instalación"
else
    log_warn "SELinux estado desconocido"
fi

# =============================================================================
section "7. IGNITION FILE"
# =============================================================================

if [ -d /etc/mdicapsrv ]; then
    log_ok "Directorio /etc/mdicapsrv/ existe"
else
    log_warn "/etc/mdicapsrv/ no existe — crear con: sudo mkdir -p /etc/mdicapsrv"
fi

if [ -f /etc/mdicapsrv/mdicapsrv.ignition ]; then
    PERMS=$(stat -c "%a" /etc/mdicapsrv/mdicapsrv.ignition)
    OWNER=$(stat -c "%U:%G" /etc/mdicapsrv/mdicapsrv.ignition)
    log_ok "mdicapsrv.ignition existe"
    if [ "$PERMS" = "640" ]; then
        log_ok "Permisos 640 correctos"
    else
        log_warn "Permisos $PERMS — deberían ser 640"
    fi
    if [ "$OWNER" = "root:root" ]; then
        log_ok "Propietario root:root correcto"
    else
        log_warn "Propietario $OWNER — debería ser root:root"
    fi
    if grep -q "^password=" /etc/mdicapsrv/mdicapsrv.ignition; then
        log_warn "password= aún presente en ignition file — eliminar post-instalación"
    else
        log_ok "password= ya eliminada del ignition file"
    fi
else
    log_warn "mdicapsrv.ignition NO existe — crear antes de instalar RPM"
    log_info "Ver configs/mdicapsrv.ignition.example"
fi

# =============================================================================
section "8. CONECTIVIDAD"
# =============================================================================

# Internet (activación licencia)
if curl -s --max-time 5 https://activation.dl.opswat.com -o /dev/null; then
    log_ok "Conectividad a activation.dl.opswat.com (activación licencia)"
else
    log_warn "Sin conectividad a activation.dl.opswat.com — activación offline necesaria"
fi

# =============================================================================
section "RESUMEN"
# =============================================================================

TOTAL=$((PASS + WARN + FAIL))
echo ""
echo -e "  Total checks: $TOTAL"
echo -e "  ${GREEN}✅ Passed: $PASS${NC}"
echo -e "  ${YELLOW}⚠️  Warnings: $WARN${NC}"
echo -e "  ${RED}❌ Failed: $FAIL${NC}"
echo ""

if [ "$FAIL" -gt 0 ]; then
    echo -e "${RED}  ❌ Sistema NO listo para instalación — resolver los FAILs${NC}"
    exit 1
elif [ "$WARN" -gt 0 ]; then
    echo -e "${YELLOW}  ⚠️  Sistema listo con advertencias — revisar WARNs antes de continuar${NC}"
    exit 0
else
    echo -e "${GREEN}  ✅ Sistema completamente listo para instalación${NC}"
    exit 0
fi
