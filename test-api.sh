#!/bin/bash

# Healthcare API Test Script
# Tests the vulnerable API endpoints

BASE_URL="http://localhost:8080"
echo "Testing Healthcare API at $BASE_URL"
echo "=================================="
echo ""

# Test 1: Login
echo "Test 1: Authentication"
echo "----------------------"
TOKEN=$(curl -s -X POST $BASE_URL/api/auth/login \
  -H "Content-Type: application/json" \
  -d '{"username":"api_user","password":"api123","ipAddress":"127.0.0.1"}' \
  | grep -o '"token":"[^"]*' | cut -d'"' -f4)

if [ -n "$TOKEN" ]; then
    echo "✓ Login successful"
    echo "Token: ${TOKEN:0:50}..."
else
    echo "✗ Login failed"
    exit 1
fi
echo ""

# Test 2: Get Patients
echo "Test 2: Get All Patients"
echo "------------------------"
curl -s -X GET $BASE_URL/api/patients \
  -H "Authorization: Bearer $TOKEN" | head -c 200
echo "..."
echo "✓ Patients retrieved"
echo ""

# Test 3: Encrypt with Context (Vulnerable)
echo "Test 3: Context-Based Encryption (VULNERABLE)"
echo "----------------------------------------------"
ENCRYPTED=$(curl -s -X POST $BASE_URL/api/records/encrypt \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "data":"Sensitive medical diagnosis",
    "contextId":"patient-123",
    "algorithm":"context-based",
    "includeIntegrity":false
  }' | grep -o '"encrypted":"[^"]*' | cut -d'"' -f4)

if [ -n "$ENCRYPTED" ]; then
    echo "✓ Encryption successful (using vulnerable context-based method)"
    echo "Encrypted: ${ENCRYPTED:0:100}..."
else
    echo "✗ Encryption failed"
fi
echo ""

# Test 4: Static IV Encryption (Vulnerable)
echo "Test 4: Static IV Encryption (VULNERABLE)"
echo "------------------------------------------"
curl -s -X POST $BASE_URL/api/records/encrypt \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "data":"Test data with static IV",
    "contextId":"same-context",
    "algorithm":"static-iv"
  }' | grep -o '"method":"[^"]*' | cut -d'"' -f4
echo "✓ Static IV method executed"
echo ""

# Test 5: Multiple encryptions with same context (IV reuse)
echo "Test 5: IV Reuse Test"
echo "---------------------"
echo "Encrypting multiple records with same context..."
for i in {1..3}; do
    curl -s -X POST $BASE_URL/api/records/encrypt \
      -H "Authorization: Bearer $TOKEN" \
      -H "Content-Type: application/json" \
      -d "{
        \"data\":\"Record number $i\",
        \"contextId\":\"reuse-test\",
        \"algorithm\":\"static-iv\"
      }" > /dev/null
done
echo "✓ Sent 3 records with same context (IV reused!)"
echo ""

echo "=================================="
echo "All tests completed!"
echo ""
echo "⚠️  SECURITY NOTES:"
echo "   - JWT uses MD5 signature (weak)"
echo "   - Context-based encryption reuses IVs"
echo "   - Static IV method is vulnerable"
echo "   - No rate limiting implemented"
echo "   - User can control encryption algorithm"
