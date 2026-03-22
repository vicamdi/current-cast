;; CurrentCast - Dynamic Domain Name System

(define-constant CONTRACT-OWNER tx-sender)
(define-constant ERR-NOT-AUTHORIZED    (err u100))
(define-constant ERR-DOMAIN-TAKEN      (err u101))
(define-constant ERR-DOMAIN-NOT-FOUND  (err u102))
(define-constant ERR-DOMAIN-EXPIRED    (err u103))
(define-constant ERR-RESOLVER-NOT-SET  (err u105))
(define-constant ERR-INVALID-CONDITION (err u108))
(define-constant REGISTRATION-FEE u1000000)
(define-constant LEASE-DURATION u52560)

(define-data-var total-domains uint u0)
(define-data-var total-revenue uint u0)

(define-map domain-records (string-ascii 64)
  { active: bool,
    expires-at: uint,
    owner: principal,
    primary-target: (string-ascii 256),
    registered-at: uint,
    ipfs-hash: (optional (string-ascii 64)),
    ssl-enabled: bool })

(define-map condition-records (string-ascii 32)
  { owner-domain: (string-ascii 64),
    target: (string-ascii 256),
    kind: (string-ascii 32),
    param-a: uint,
    param-b: uint,
    enabled: bool })

(define-map chain-records (string-ascii 32)
  { owner-domain: (string-ascii 64),
    target: (string-ascii 256) })

(define-map resolver-records principal
  { active: bool, description: (string-ascii 128) })

(define-map domain-resolver-map (string-ascii 64)
  { resolver: principal })

(define-map domain-resolve-count (string-ascii 64) { count: uint })
(define-map domain-sub-count (string-ascii 64) { count: uint })

(define-private (get-owner (name (string-ascii 64)))
  (match (map-get? domain-records name)
    d (get owner d)
    CONTRACT-OWNER))

(define-private (domain-is-active (name (string-ascii 64)))
  (match (map-get? domain-records name)
    d (and (get active d) (> (get expires-at d) block-height))
    false))

(define-private (inc-resolve-count (name (string-ascii 64)))
  (let ((c (default-to { count: u0 } (map-get? domain-resolve-count name))))
    (map-set domain-resolve-count name { count: (+ (get count c) u1) })))

(define-public (register-domain
    (name (string-ascii 64))
    (primary-target (string-ascii 256))
    (ssl-enabled bool))
  (let ((existing (map-get? domain-records name)))
    (asserts!
      (match existing d (> block-height (get expires-at d)) true)
      ERR-DOMAIN-TAKEN)
    (try! (stx-transfer? REGISTRATION-FEE tx-sender (as-contract tx-sender)))
    (map-set domain-records name
      { active: true,
        expires-at: (+ block-height LEASE-DURATION),
        owner: tx-sender,
        primary-target: primary-target,
        registered-at: block-height,
        ipfs-hash: none,
        ssl-enabled: ssl-enabled })
    (var-set total-domains (+ (var-get total-domains) u1))
    (var-set total-revenue (+ (var-get total-revenue) REGISTRATION-FEE))
    (ok name)))

(define-public (renew-domain (name (string-ascii 64)))
  (let ((d (unwrap! (map-get? domain-records name) ERR-DOMAIN-NOT-FOUND)))
    (asserts! (is-eq tx-sender (get owner d)) ERR-NOT-AUTHORIZED)
    (try! (stx-transfer? REGISTRATION-FEE tx-sender (as-contract tx-sender)))
    (map-set domain-records name
      (merge d { expires-at: (+ (get expires-at d) LEASE-DURATION) }))
    (var-set total-revenue (+ (var-get total-revenue) REGISTRATION-FEE))
    (ok name)))

(define-public (transfer-domain (name (string-ascii 64)) (new-owner principal))
  (let ((d (unwrap! (map-get? domain-records name) ERR-DOMAIN-NOT-FOUND)))
    (asserts! (is-eq tx-sender (get owner d)) ERR-NOT-AUTHORIZED)
    (asserts! (domain-is-active name) ERR-DOMAIN-EXPIRED)
    (map-set domain-records name (merge d { owner: new-owner }))
    (ok true)))

(define-public (set-primary-target
    (name (string-ascii 64))
    (target (string-ascii 256)))
  (let ((d (unwrap! (map-get? domain-records name) ERR-DOMAIN-NOT-FOUND)))
    (asserts! (is-eq tx-sender (get owner d)) ERR-NOT-AUTHORIZED)
    (asserts! (domain-is-active name) ERR-DOMAIN-EXPIRED)
    (map-set domain-records name (merge d { primary-target: target }))
    (ok true)))

(define-public (set-ipfs-hash
    (name (string-ascii 64))
    (hash (optional (string-ascii 64))))
  (let ((d (unwrap! (map-get? domain-records name) ERR-DOMAIN-NOT-FOUND)))
    (asserts! (is-eq tx-sender (get owner d)) ERR-NOT-AUTHORIZED)
    (map-set domain-records name (merge d { ipfs-hash: hash }))
    (ok true)))

(define-public (set-condition
    (name (string-ascii 64))
    (cid (string-ascii 32))
    (kind (string-ascii 32))
    (target (string-ascii 256))
    (param-a uint)
    (param-b uint))
  (begin
    (asserts! (is-eq tx-sender (get-owner name)) ERR-NOT-AUTHORIZED)
    (asserts! (domain-is-active name) ERR-DOMAIN-EXPIRED)
    (map-set condition-records cid
      { owner-domain: name,
        target: target,
        kind: kind,
        param-a: param-a,
        param-b: param-b,
        enabled: true })
    (ok true)))

(define-public (disable-condition
    (name (string-ascii 64))
    (cid (string-ascii 32)))
  (let ((c (unwrap! (map-get? condition-records cid) ERR-INVALID-CONDITION)))
    (asserts! (is-eq tx-sender (get-owner name)) ERR-NOT-AUTHORIZED)
    (asserts! (is-eq (get owner-domain c) name) ERR-NOT-AUTHORIZED)
    (map-set condition-records cid (merge c { enabled: false }))
    (ok true)))

(define-public (set-chain-target
    (name (string-ascii 64))
    (cid (string-ascii 32))
    (target (string-ascii 256)))
  (begin
    (asserts! (is-eq tx-sender (get-owner name)) ERR-NOT-AUTHORIZED)
    (asserts! (domain-is-active name) ERR-DOMAIN-EXPIRED)
    (map-set chain-records cid
      { owner-domain: name, target: target })
    (ok true)))

(define-public (remove-chain-target
    (name (string-ascii 64))
    (cid (string-ascii 32)))
  (let ((b (unwrap! (map-get? chain-records cid) ERR-DOMAIN-NOT-FOUND)))
    (asserts! (is-eq tx-sender (get-owner name)) ERR-NOT-AUTHORIZED)
    (asserts! (is-eq (get owner-domain b) name) ERR-NOT-AUTHORIZED)
    (map-delete chain-records cid)
    (ok true)))

(define-public (subscribe (name (string-ascii 64)))
  (let ((c (default-to { count: u0 } (map-get? domain-sub-count name))))
    (asserts! (domain-is-active name) ERR-DOMAIN-EXPIRED)
    (map-set domain-sub-count name { count: (+ (get count c) u1) })
    (ok true)))

(define-public (unsubscribe (name (string-ascii 64)))
  (let ((c (default-to { count: u0 } (map-get? domain-sub-count name))))
    (map-set domain-sub-count name
      { count: (if (> (get count c) u0) (- (get count c) u1) u0) })
    (ok true)))

(define-public (approve-resolver
    (r principal)
    (description (string-ascii 128)))
  (begin
    (asserts! (is-eq tx-sender CONTRACT-OWNER) ERR-NOT-AUTHORIZED)
    (map-set resolver-records r { active: true, description: description })
    (ok true)))

(define-public (revoke-resolver (r principal))
  (let ((entry (unwrap! (map-get? resolver-records r) ERR-RESOLVER-NOT-SET)))
    (asserts! (is-eq tx-sender CONTRACT-OWNER) ERR-NOT-AUTHORIZED)
    (map-set resolver-records r (merge entry { active: false }))
    (ok true)))

(define-public (set-domain-resolver
    (name (string-ascii 64))
    (r principal))
  (begin
    (asserts! (is-eq tx-sender (get-owner name)) ERR-NOT-AUTHORIZED)
    (asserts!
      (match (map-get? resolver-records r) entry (get active entry) false)
      ERR-RESOLVER-NOT-SET)
    (map-set domain-resolver-map name { resolver: r })
    (ok true)))

(define-public (withdraw-fees (amount uint))
  (begin
    (asserts! (is-eq tx-sender CONTRACT-OWNER) ERR-NOT-AUTHORIZED)
    (as-contract (stx-transfer? amount tx-sender CONTRACT-OWNER))))

(define-public (resolve (name (string-ascii 64)))
  (let ((d (unwrap! (map-get? domain-records name) ERR-DOMAIN-NOT-FOUND)))
    (asserts! (domain-is-active name) ERR-DOMAIN-EXPIRED)
    (inc-resolve-count name)
    (ok (get primary-target d))))

(define-read-only (resolve-readonly (name (string-ascii 64)))
  (match (map-get? domain-records name)
    d (if (and (get active d) (> (get expires-at d) block-height))
        (ok (get primary-target d))
        ERR-DOMAIN-EXPIRED)
    ERR-DOMAIN-NOT-FOUND))

(define-read-only (resolve-with-condition
    (name (string-ascii 64))
    (cid (string-ascii 32)))
  (let ((d (unwrap! (map-get? domain-records name) ERR-DOMAIN-NOT-FOUND))
        (c (unwrap! (map-get? condition-records cid) ERR-INVALID-CONDITION)))
    (asserts! (and (get active d) (> (get expires-at d) block-height))
              ERR-DOMAIN-EXPIRED)
    (if (get enabled c)
      (ok (get target c))
      (ok (get primary-target d)))))

(define-read-only (resolve-chain (cid (string-ascii 32)))
  (match (map-get? chain-records cid)
    b (ok (get target b))
    ERR-DOMAIN-NOT-FOUND))

(define-read-only (get-domain (name (string-ascii 64)))
  (map-get? domain-records name))

(define-read-only (get-condition (cid (string-ascii 32)))
  (map-get? condition-records cid))

(define-read-only (get-chain-target (cid (string-ascii 32)))
  (map-get? chain-records cid))

(define-read-only (get-domain-resolver (name (string-ascii 64)))
  (map-get? domain-resolver-map name))

(define-read-only (get-resolve-count (name (string-ascii 64)))
  (default-to { count: u0 } (map-get? domain-resolve-count name)))

(define-read-only (get-subscriber-count (name (string-ascii 64)))
  (default-to { count: u0 } (map-get? domain-sub-count name)))

(define-read-only (is-available (name (string-ascii 64)))
  (match (map-get? domain-records name)
    d (<= (get expires-at d) block-height)
    true))

(define-read-only (is-resolver-approved (r principal))
  (match (map-get? resolver-records r) entry (get active entry) false))

(define-read-only (get-stats)
  { contract-owner: CONTRACT-OWNER,
    total-domains: (var-get total-domains),
    total-revenue: (var-get total-revenue) })
