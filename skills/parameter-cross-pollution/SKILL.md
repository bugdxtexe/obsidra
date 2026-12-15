---
name: parameter-cross-pollution
aliases: ["parameter-cross-pollution"]
category: methodology
description: Test methodology for cross-parameter and cross-endpoint pollution — discover when a parameter from Endpoint A influences behavior at Endpoint B, uncovering hidden coupling bugs invisible to single-endpoint testing
depends_on: [business-logic-mapper]
---

# Parameter Cross-Pollution

Standard parameter testing examines each endpoint in isolation: send bad values to `/api/orders?price=BAD`, observe the response. But modern applications chain multiple endpoints together — a value set in Endpoint A flows through internal state to affect behavior at Endpoint B. Parameters don't exist in isolation; they cross-pollinate across the application. This methodology discovers the hidden coupling between endpoints that single-endpoint testing misses.

## The Cross-Pollution Model

```
Endpoint A: POST /api/cart/add    { product_id, quantity }
    ↓ (stored in server-side state: cart, session, database, cache)
Endpoint B: POST /api/cart/checkout { shipping_address, payment_token }
    ↓ (reads price from cart state set by Endpoint A)
Endpoint C: POST /api/orders/create { ... }
    ↓
Impact: quantity=-1 at A → negative total at B → refund at C
```

The parameter from Endpoint A polluted the behavior of Endpoint B. No single-endpoint test would find this.

## Phase 1: State Variable Identification

### Discover What Persists Between Requests

```bash
# Method: Observe state changes across sequential requests
# 1. Request resource → observe state
# 2. Make a modification → observe state change
# 3. Request resource again → observe persistence

# Session variable discovery
curl -c cookies.txt -b cookies.txt https://target.com/api/profile
# Note all response fields
curl -c cookies.txt -b cookies.txt -X POST https://target.com/api/profile \
    -H 'Content-Type: application/json' \
    -d '{"name": "test_value", "theme": "dark"}'
# Note which fields persist on next GET

# Cross-endpoint state flow
# POST to endpoint A, then GET endpoint B — does A's input appear in B's output?
curl -c cookies.txt -X POST https://target.com/api/cart/add \
    -H 'Content-Type: application/json' \
    -d '{"product_id": 42, "quantity": 999}'
curl -b cookies.txt https://target.com/api/cart | jq '.items[] | select(.product_id == 42)'
# If quantity:999 appears → state was stored and retrieved
```

### Map Endpoint Dependencies

For each pair of endpoints that modify the same resource type, document:

```
Resource: shopping_cart
Endpoint A: POST /api/cart/add       → writes: items, quantities, prices
Endpoint B: POST /api/cart/remove    → writes: items, quantities
Endpoint C: GET  /api/cart           → reads:  items, quantities, prices, total
Endpoint D: POST /api/cart/checkout  → reads:  items, quantities, total
                                     → writes: order, payment, inventory

Cross-pollution pair: A→D: quantity set at A affects total at D
Cross-pollution pair: B→D: removed item at B changes total at D
Cross-pollution pair: A→B: same item modified by both = potential race condition
```

## Phase 2: Cross-Endpoint Injection

### Parameter Carry-Over Testing

```bash
# Test: Does a bad value at Endpoint A corrupt behavior at Endpoint B?
# Pattern: Set bad value → trigger dependent endpoint → observe corruption

# 1. Inject extreme value at source endpoint
curl -c cookies.txt -X POST https://target.com/api/cart/add \
    -H 'Content-Type: application/json' \
    -d '{"product_id": 42, "quantity": -1}'
# → Checkout with negative quantity
curl -b cookies.txt -X POST https://target.com/api/cart/checkout \
    -H 'Content-Type: application/json' \
    -d '{"shipping_address": "...", "payment_method": "card_xxx"}'
# → Does checkout succeed with negative total? REFUND instead of CHARGE?

# 2. Inject type confusion at source, observe at destination
curl -c cookies.txt -X POST https://target.com/api/cart/add \
    -H 'Content-Type: application/json' \
    -d '{"product_id": "42 OR 1=1", "quantity": 1}'
# → If product_id is stored as-is and later used in SQL → SQLi at checkout

# 3. Inject boundary value at source
curl -c cookies.txt -X POST https://target.com/api/cart/add \
    -H 'Content-Type: application/json' \
    -d '{"product_id": 42, "quantity": 9999999999999999}'
# → Integer overflow at total calculation during checkout
```

### Parameter Name Collision

```bash
# What if two endpoints use the same parameter name for different purposes?
# Endpoint A: POST /api/settings  {"theme": "dark"}      → user preference
# Endpoint B: GET  /api/render    {"theme": "dark"}      → template selection
# Endpoint C: POST /api/admin     {"theme": "malicious"}  → stored in DB
# Does Endpoint B read from user settings OR admin settings?

# Test: Set parameter at one endpoint, check if it affects another
curl -c cookies.txt -X POST https://target.com/api/settings \
    -d 'theme=../../../etc/passwd'
curl -b cookies.txt https://target.com/api/render?page=home
# If render() uses the stored theme value for template path → path traversal
```

### Multi-Step Workflow Parameter Propagation

```bash
# In multi-step workflows, parameters from Step 1 propagate to Step 3
# Step 1: POST /checkout/address  { "country": "US" }
# Step 2: POST /checkout/shipping { "method": "express" }
# Step 3: POST /checkout/payment  { ... }
# Step 4: POST /checkout/confirm  { ... }

# Test: Inject at Step 1, observe at Step 4
curl -c cookies.txt -X POST https://target.com/checkout/address \
    -H 'Content-Type: application/json' \
    -d '{"country": "XX", "zip": "00000"}'
curl -b cookies.txt -X POST https://target.com/checkout/shipping \
    -H 'Content-Type: application/json' \
    -d '{"method": "express"}'
curl -b cookies.txt -X POST https://target.com/checkout/confirm
# Does country="XX" bypass tax calculation? Does it bypass shipping restrictions?
```

## Phase 3: Cross-Resource Contamination

### Resource ID Confusion

```bash
# If resources share ID namespaces, IDs can cross-pollute:
# /api/users/123/profile
# /api/orders/123
# → What if an order has the same ID as a user?

# Test: Reference one resource type through another's endpoint
curl -c cookies.txt https://target.com/api/users/1/profile
# Extract user ID pattern
curl -b cookies.txt https://target.com/api/orders/1
# Does order with ID matching user ID reveal user data?

# Test nested resource confusion
curl -b cookies.txt https://target.com/api/users/1/orders
# Expected: returns orders for user 1
curl -b cookies.txt https://target.com/api/orders/1/users
# Unexpected: does this return users associated with order 1? (BFLA)
```

### Cache-Based Cross-Pollution

```bash
# Parameters that influence cache keys can pollute other users' views
# Test: Request with cache-influencing parameter
curl -s 'https://target.com/api/products?category=shoes&cache_buster=test'
# Observe: X-Cache: MISS, then X-Cache: HIT on repeat

# Test: Poison the cache for other users
curl -s 'https://target.com/api/products?category=shoes' \
    -H 'X-Forwarded-Host: attacker.com'
# If host header influences cache key and response content:
# → Response cached with attacker.com in redirects/api URLs
# → Served to subsequent users requesting the same URL
```

### Database State Carryover

```bash
# When endpoints share database tables, a write to one can corrupt reads from another
# Test: Write via one endpoint, read via another
curl -c cookies.txt -X POST https://target.com/api/profile \
    -d 'bio=<script>alert(1)</script>'
curl -b cookies.txt https://target.com/api/search?q=user_bio
# If search indexes user bios and returns them unsanitized → stored XSS via cross-endpoint flow
```

## Phase 4: Temporal Cross-Pollution

### Stale State Exploitation

```bash
# State set by Endpoint A persists and is used by Endpoint B minutes/hours later
# → Price set at 3pm, used at 3:05pm after price change
# → Token generated at step 1, validated at step 4 after expiration window

# Test: Set state, wait, then trigger dependent endpoint
curl -c cookies.txt -X POST https://target.com/api/cart/add \
    -d 'product_id=42&quantity=1'
# Wait for price change or inventory change
sleep 300  # 5 minutes
curl -b cookies.txt -X POST https://target.com/api/cart/checkout
# Does it use the price AT ADD TIME or AT CHECKOUT TIME?
# If AT ADD TIME → stale price exploit (buy at old price after increase)
```

### Session Aging Effects

```bash
# Session data behavior over time:
# - Token expiration but session data still valid
# - Session refresh creates new ID but copies old data (carrying corruption forward)
# - Logout doesn't clear server-side session data → re-login inherits old state

# Test: Accumulate state, logout, login as different user
curl -c cookies.txt -X POST https://target.com/api/login \
    -d 'user=attacker&pass=xxx'
curl -b cookies.txt -X POST https://target.com/api/cart/add \
    -d 'product_id=999&quantity=1'
curl -b cookies.txt https://target.com/api/logout
curl -c cookies2.txt -X POST https://target.com/api/login \
    -d 'user=victim&pass=yyy'
curl -b cookies2.txt https://target.com/api/cart
# If victim inherits attacker's cart → session fixation / improper session clearing
```

## Phase 5: Cross-Protocol Pollution

### HTTP → WebSocket Contamination

```bash
# HTTP request sets state that WebSocket reads:
# 1. HTTP POST to set user role
# 2. WebSocket connect picks up that role
# 3. HTTP POST to change role → WebSocket still uses old role (stale)
# OR → WebSocket picks up changed role without re-auth

# Test: Modify state via REST, observe via WebSocket
curl -c cookies.txt -X POST https://target.com/api/settings \
    -d '{"notifications": "malicious_config"}'
# Connect via WebSocket — does it read the poisoned setting?
```

### REST → GraphQL Contamination

```bash
# REST endpoint updates a resource, GraphQL query reads it
# → GraphQL may have different authorization than REST

curl -c cookies.txt -X POST https://target.com/api/admin/users/1 \
    -d 'role=admin'
# Now query via GraphQL:
curl -b cookies.txt -X POST https://target.com/graphql \
    -H 'Content-Type: application/json' \
    -d '{"query": "{ user(id: 1) { role } }"}'
# → GraphQL reads the escalated role
```

## Testing Methodology

### Phase 1: Endpoint Dependency Mapping
- [ ] Enumerate all endpoints that modify the same resource type
- [ ] Map data flow: which endpoints WRITE, which endpoints READ each field
- [ ] Identify endpoint pairs with shared state
- [ ] Document parameters that appear in multiple endpoints

### Phase 2: Cross-Endpoint Injection
- [ ] For each writer→reader pair: inject bad value at writer, observe at reader
- [ ] Test with boundary values (null, empty, max, min, negative, zero)
- [ ] Test with type confusion (string where int expected, array where object)
- [ ] Test with injection payloads (SQL, XSS, path traversal, command injection)

### Phase 3: Multi-Step Workflow Testing
- [ ] Map complete multi-step flows (cart, checkout, onboarding, setup)
- [ ] Inject at each step, observe at final step
- [ ] Test step skipping with stored state from earlier steps
- [ ] Test parameter name collisions across workflow steps

### Phase 4: Temporal Testing
- [ ] Stale state test: set value, wait, trigger reader
- [ ] Session carryover test: logout/login, check residual state
- [ ] Timeout/expiry edge: set state near expiration boundary, test

### Phase 5: Cross-Protocol Testing
- [ ] HTTP→WebSocket state contamination
- [ ] REST→GraphQL state contamination
- [ ] API→Webhook state contamination (server-triggered callbacks)

## Validation

- **Cross-pollution confirmed**: Parameter from Endpoint A affected behavior at Endpoint B
- **Stale state exploit**: Outdated value from writer used by reader after state changed
- **Resource confusion**: ID or parameter from one resource namespace leaked into another
- **Cache pollution**: Attacker-controlled parameter influenced cached response for other users

## Pro Tips

1. Map every endpoint's WRITE fields and READ fields before testing — the writer→reader matrix is your test plan
2. Zero and negative values in quantities/prices are the highest-yield cross-pollution test — they produce refunds, negative totals, and bypasses
3. Multi-step checkout flows are the richest cross-pollution surface — parameters set at address entry affect payment calculation 3 steps later
4. Cache key cross-pollution (X-Forwarded-Host, X-Forwarded-Proto, Origin) affects ALL users, not just the attacker — test these first
5. Logout doesn't always clear server-side state — re-login as different user and check for inherited state
6. WebSocket connections established before a state change often don't re-read the state — stale data privilege escalation
7. GraphQL resolvers often have different data sources than REST endpoints for the same resource — test both paths
