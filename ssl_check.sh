#!/bin/bash
# ssl_check.sh - SSL/TLS certificate status checker

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
NC='\033[0m'

# Configuration
CERT_DIRS=("/etc/ssl/certs" "/etc/pki/tls/certs" "/etc/nginx/ssl" "/etc/apache2/ssl")
EXPIRY_WARNING_DAYS=30

show_usage() {
    echo "Usage: $0 [options] [certificate|domain]"
    echo "Options:"
    echo "  -f FILE      Check specific certificate file"
    echo "  -d DOMAIN    Check remote domain certificate"
    echo "  -p PORT      Specify port (default: 443)"
    echo "  -a           Check all local certificates"
    echo "  -e           Show only expiring certificates"
    echo "  -v           Verbose output"
    echo "  -h           Show this help"
    echo ""
    echo "Examples:"
    echo "  $0 -f /etc/ssl/certs/server.crt"
    echo "  $0 -d google.com"
    echo "  $0 -d mail.example.com -p 993"
    echo "  $0 -a                    # Check all local certs"
    echo "  $0 -e                    # Show expiring certs only"
}

check_certificate_file() {
    local cert_file="$1"
    local verbose="$2"
    
    if [[ ! -f "$cert_file" ]]; then
        echo -e "${RED}Certificate file not found: $cert_file${NC}"
        return 1
    fi
    
    echo -e "${CYAN}Certificate: $(basename "$cert_file")${NC}"
    echo "File: $cert_file"
    
    # Basic certificate info
    local subject=$(openssl x509 -in "$cert_file" -noout -subject 2>/dev/null | sed 's/subject=//')
    local issuer=$(openssl x509 -in "$cert_file" -noout -issuer 2>/dev/null | sed 's/issuer=//')
    local start_date=$(openssl x509 -in "$cert_file" -noout -startdate 2>/dev/null | cut -d= -f2)
    local end_date=$(openssl x509 -in "$cert_file" -noout -enddate 2>/dev/null | cut -d= -f2)
    
    echo "Subject: $subject"
    echo "Issuer: $issuer"
    echo "Valid from: $start_date"
    echo "Valid until: $end_date"
    
    # Calculate days until expiry
    local end_epoch=$(date -d "$end_date" +%s 2>/dev/null)
    local now_epoch=$(date +%s)
    local days_until_expiry=$(( (end_epoch - now_epoch) / 86400 ))
    
    if [[ $days_until_expiry -lt 0 ]]; then
        echo -e "Status: ${RED}EXPIRED${NC} ($((days_until_expiry * -1)) days ago)"
    elif [[ $days_until_expiry -lt $EXPIRY_WARNING_DAYS ]]; then
        echo -e "Status: ${YELLOW}EXPIRING SOON${NC} ($days_until_expiry days remaining)"
    else
        echo -e "Status: ${GREEN}VALID${NC} ($days_until_expiry days remaining)"
    fi
    
    if [[ "$verbose" == true ]]; then
        echo ""
        echo "Certificate Details:"
        openssl x509 -in "$cert_file" -noout -text | head -20
    fi
    
    echo ""
}

check_remote_certificate() {
    local domain="$1"
    local port="${2:-443}"
    local verbose="$3"
    
    echo -e "${CYAN}Remote Certificate Check: $domain:$port${NC}"
    
    # Test connectivity first
    if ! timeout 5 bash -c "</dev/tcp/$domain/$port" 2>/dev/null; then
        echo -e "${RED}Cannot connect to $domain:$port${NC}"
        return 1
    fi
    
    # Get certificate info
    local cert_info=$(echo | timeout 10 openssl s_client -connect "$domain:$port" -servername "$domain" 2>/dev/null | openssl x509 -noout -subject -issuer -dates 2>/dev/null)
    
    if [[ -z "$cert_info" ]]; then
        echo -e "${RED}Failed to retrieve certificate information${NC}"
        return 1
    fi
    
    local subject=$(echo "$cert_info" | grep "subject=" | sed 's/subject=//')
    local issuer=$(echo "$cert_info" | grep "issuer=" | sed 's/issuer=//')
    local start_date=$(echo "$cert_info" | grep "notBefore=" | cut -d= -f2)
    local end_date=$(echo "$cert_info" | grep "notAfter=" | cut -d= -f2)
    
    echo "Subject: $subject"
    echo "Issuer: $issuer"
    echo "Valid from: $start_date"
    echo "Valid until: $end_date"
    
    # Calculate expiry
    local end_epoch=$(date -d "$end_date" +%s 2>/dev/null)
    local now_epoch=$(date +%s)
    local days_until_expiry=$(( (end_epoch - now_epoch) / 86400 ))
    
    if [[ $days_until_expiry -lt 0 ]]; then
        echo -e "Status: ${RED}EXPIRED${NC}"
    elif [[ $days_until_expiry -lt $EXPIRY_WARNING_DAYS ]]; then
        echo -e "Status: ${YELLOW}EXPIRING SOON${NC} ($days_until_expiry days)"
    else
        echo -e "Status: ${GREEN}VALID${NC} ($days_until_expiry days)"
    fi
    
    # SSL Labs grade (if verbose)
    if [[ "$verbose" == true ]]; then
        echo ""
        echo "Testing SSL configuration..."
        local ssl_test=$(echo | timeout 10 openssl s_client -connect "$domain:$port" -servername "$domain" 2>/dev/null)
        
        # Check for common issues
        if echo "$ssl_test" | grep -q "Verify return code: 0"; then
            echo -e "Certificate verification: ${GREEN}PASSED${NC}"
        else
            echo -e "Certificate verification: ${YELLOW}ISSUES DETECTED${NC}"
        fi
        
        # Protocol support
        echo "Supported protocols:"
        for proto in tls1_3 tls1_2 tls1_1 tls1; do
            if timeout 5 openssl s_client -connect "$domain:$port" -"$proto" </dev/null &>/dev/null; then
                echo "  $proto: ${GREEN}Supported${NC}"
            fi
        done
    fi
    
    echo ""
}

scan_local_certificates() {
    local expiring_only="$1"
    local verbose="$2"
    
    echo -e "${BLUE}=== Local Certificate Scan ===${NC}"
    echo ""
    
    local cert_count=0
    local expiring_count=0
    
    for cert_dir in "${CERT_DIRS[@]}"; do
        if [[ -d "$cert_dir" ]]; then
            echo -e "${CYAN}Scanning: $cert_dir${NC}"
            
            find "$cert_dir" -name "*.crt" -o -name "*.pem" -o -name "*.cert" 2>/dev/null | while read cert_file; do
                if openssl x509 -in "$cert_file" -noout 2>/dev/null; then
                    cert_count=$((cert_count + 1))
                    
                    local end_date=$(openssl x509 -in "$cert_file" -noout -enddate 2>/dev/null | cut -d= -f2)
                    local end_epoch=$(date -d "$end_date" +%s 2>/dev/null)
                    local now_epoch=$(date +%s)
                    local days_until_expiry=$(( (end_epoch - now_epoch) / 86400 ))
                    
                    if [[ "$expiring_only" == true ]]; then
                        if [[ $days_until_expiry -lt $EXPIRY_WARNING_DAYS ]]; then
                            check_certificate_file "$cert_file" "$verbose"
                            expiring_count=$((expiring_count + 1))
                        fi
                    else
                        check_certificate_file "$cert_file" "$verbose"
                    fi
                fi
            done
            echo ""
        fi
    done
    
    if [[ "$expiring_only" == true ]]; then
        echo "Found $expiring_count certificates expiring within $EXPIRY_WARNING_DAYS days"
    else
        echo "Scanned $cert_count certificates"
    fi
}

# Parse options
CERT_FILE=""
DOMAIN=""
PORT="443"
CHECK_ALL=false
EXPIRING_ONLY=false
VERBOSE=false

while getopts "f:d:p:aevh" opt; do
    case $opt in
        f) CERT_FILE="$OPTARG" ;;
        d) DOMAIN="$OPTARG" ;;
        p) PORT="$OPTARG" ;;
        a) CHECK_ALL=true ;;
        e) EXPIRING_ONLY=true ;;
        v) VERBOSE=true ;;
        h) show_usage; exit 0 ;;
        *) show_usage; exit 1 ;;
    esac
done

# Main execution
if [[ -n "$CERT_FILE" ]]; then
    check_certificate_file "$CERT_FILE" "$VERBOSE"
elif [[ -n "$DOMAIN" ]]; then
    check_remote_certificate "$DOMAIN" "$PORT" "$VERBOSE"
elif [[ "$CHECK_ALL" == true ]] || [[ "$EXPIRING_ONLY" == true ]]; then
    scan_local_certificates "$EXPIRING_ONLY" "$VERBOSE"
else
    show_usage
fi%     
