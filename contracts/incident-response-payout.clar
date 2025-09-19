;; Incident Response Payout Contract
;; Smart contract for immediate payouts upon verified security breaches
;; This contract handles automated payout calculations, instant fund transfers, coverage validation, and claim history tracking

;; Define constants
(define-constant CONTRACT-OWNER tx-sender)
(define-constant MIN-POLICY-AMOUNT u1000000) ;; 1 STX minimum
(define-constant MAX-POLICY-AMOUNT u1000000000000) ;; 1M STX maximum
(define-constant PREMIUM-RATE u5) ;; 5% annual premium rate
(define-constant MAX-PAYOUT-MULTIPLIER u5) ;; Max 5x payout based on severity
(define-constant CLAIM-PROCESSING-FEE u10000) ;; 0.01 STX processing fee
(define-constant VERIFICATION-GRACE-PERIOD u86400) ;; 24 hours

;; Error constants
(define-constant ERR-NOT-AUTHORIZED (err u300))
(define-constant ERR-INVALID-POLICY (err u301))
(define-constant ERR-POLICY-NOT-FOUND (err u302))
(define-constant ERR-INSUFFICIENT-FUNDS (err u303))
(define-constant ERR-INVALID-AMOUNT (err u304))
(define-constant ERR-POLICY-EXPIRED (err u305))
(define-constant ERR-CLAIM-NOT-FOUND (err u306))
(define-constant ERR-CLAIM-ALREADY-PROCESSED (err u307))
(define-constant ERR-INVALID-BREACH-VERIFICATION (err u308))
(define-constant ERR-PAYOUT-LIMIT-EXCEEDED (err u309))
(define-constant ERR-POLICY-NOT-ACTIVE (err u310))
(define-constant ERR-INVALID-CLAIM (err u311))
(define-constant ERR-TRANSFER-FAILED (err u312))

;; Data variables
(define-data-var admin-address principal tx-sender)
(define-data-var policy-counter uint u0)
(define-data-var claim-counter uint u0)
(define-data-var total-premiums-collected uint u0)
(define-data-var total-payouts-made uint u0)
(define-data-var insurance-pool-balance uint u0)
(define-data-var emergency-reserve uint u0)
(define-data-var minimum-pool-threshold uint u10000000000) ;; 10,000 STX minimum

;; Status constants
(define-constant POLICY-STATUS-ACTIVE "active")
(define-constant POLICY-STATUS-EXPIRED "expired")
(define-constant POLICY-STATUS-SUSPENDED "suspended")
(define-constant POLICY-STATUS-CANCELLED "cancelled")

(define-constant CLAIM-STATUS-PENDING "pending")
(define-constant CLAIM-STATUS-APPROVED "approved")
(define-constant CLAIM-STATUS-PAID "paid")
(define-constant CLAIM-STATUS-REJECTED "rejected")

;; Define data maps
(define-map insurance-policies
  { policy-id: uint }
  {
    policyholder: principal,
    coverage-amount: uint,
    premium-amount: uint,
    start-date: uint,
    end-date: uint,
    policy-status: (string-ascii 16),
    coverage-type: (string-ascii 64),
    risk-score: uint,
    last-premium-payment: uint
  }
)

(define-map claim-records
  { claim-id: uint }
  {
    policy-id: uint,
    claimant: principal,
    breach-id: uint,
    claim-amount: uint,
    severity-multiplier: uint,
    claim-timestamp: uint,
    processing-deadline: uint,
    claim-status: (string-ascii 16),
    verification-score: uint,
    payout-amount: uint
  }
)

(define-map payout-history
  { payout-id: uint }
  {
    claim-id: uint,
    recipient: principal,
    amount: uint,
    payout-timestamp: uint,
    transaction-hash: (buff 32),
    payout-method: (string-ascii 32)
  }
)

(define-map policy-claims-count
  { policy-id: uint }
  { total-claims: uint, paid-claims: uint, total-paid-amount: uint }
)

(define-map coverage-types
  { coverage-type: (string-ascii 64) }
  {
    base-premium-rate: uint,
    max-coverage: uint,
    risk-multiplier: uint,
    is-active: bool
  }
)

(define-map policyholder-stats
  { policyholder: principal }
  {
    total-policies: uint,
    active-policies: uint,
    total-claims: uint,
    total-received: uint,
    risk-rating: uint
  }
)

;; Initialize contract with default coverage types
(begin
  (map-set coverage-types 
    { coverage-type: "basic-cyber" }
    { base-premium-rate: u3, max-coverage: u100000000000, risk-multiplier: u1, is-active: true })
  (map-set coverage-types 
    { coverage-type: "enterprise-cyber" }
    { base-premium-rate: u5, max-coverage: u500000000000, risk-multiplier: u2, is-active: true })
  (map-set coverage-types 
    { coverage-type: "premium-cyber" }
    { base-premium-rate: u8, max-coverage: u1000000000000, risk-multiplier: u3, is-active: true })
)

;; Read-only functions
(define-read-only (get-policy (policy-id uint))
  (map-get? insurance-policies { policy-id: policy-id })
)

(define-read-only (get-claim (claim-id uint))
  (map-get? claim-records { claim-id: claim-id })
)

(define-read-only (get-payout-history (payout-id uint))
  (map-get? payout-history { payout-id: payout-id })
)

(define-read-only (get-policy-claims (policy-id uint))
  (map-get? policy-claims-count { policy-id: policy-id })
)

(define-read-only (get-coverage-type (coverage-type (string-ascii 64)))
  (map-get? coverage-types { coverage-type: coverage-type })
)

(define-read-only (get-policyholder-stats (policyholder principal))
  (map-get? policyholder-stats { policyholder: policyholder })
)

(define-read-only (get-pool-status)
  {
    pool-balance: (var-get insurance-pool-balance),
    emergency-reserve: (var-get emergency-reserve),
    total-premiums: (var-get total-premiums-collected),
    total-payouts: (var-get total-payouts-made),
    pool-utilization: (if (> (var-get total-premiums-collected) u0)
                        (/ (* (var-get total-payouts-made) u100) (var-get total-premiums-collected))
                        u0)
  }
)

(define-read-only (calculate-premium (coverage-amount uint) (coverage-type (string-ascii 64)) (risk-score uint))
  (let (
    (coverage-info (unwrap! (map-get? coverage-types { coverage-type: coverage-type }) (err "invalid-coverage-type")))
  )
    (ok (/ (* coverage-amount (* (get base-premium-rate coverage-info) (+ u100 risk-score))) u10000))
  )
)

(define-read-only (calculate-payout-amount (claim-id uint))
  (let (
    (claim-data (unwrap! (map-get? claim-records { claim-id: claim-id }) (err "claim-not-found")))
    (policy-data (unwrap! (map-get? insurance-policies { policy-id: (get policy-id claim-data) }) (err "policy-not-found")))
  )
    (let (
      (base-amount (get claim-amount claim-data))
      (severity-multiplier (get severity-multiplier claim-data))
      (verification-score (get verification-score claim-data))
      (coverage-limit (get coverage-amount policy-data))
    )
      (ok (if (> (* base-amount (if (< severity-multiplier u1) u1 (if (> severity-multiplier MAX-PAYOUT-MULTIPLIER) MAX-PAYOUT-MULTIPLIER severity-multiplier))) coverage-limit) coverage-limit (* base-amount (if (< severity-multiplier u1) u1 (if (> severity-multiplier MAX-PAYOUT-MULTIPLIER) MAX-PAYOUT-MULTIPLIER severity-multiplier)))))
    )
  )
)

(define-read-only (is-policy-valid (policy-id uint))
  (let (
    (policy (map-get? insurance-policies { policy-id: policy-id }))
    (current-time burn-block-height)
  )
    (match policy
      policy-data
        (and 
          (is-eq (get policy-status policy-data) POLICY-STATUS-ACTIVE)
          (> (get end-date policy-data) current-time)
        )
      false
    )
  )
)

;; Administrative functions
(define-public (set-admin (new-admin principal))
  (begin
    (asserts! (is-eq tx-sender (var-get admin-address)) ERR-NOT-AUTHORIZED)
    (var-set admin-address new-admin)
    (ok true)
  )
)

(define-public (add-coverage-type 
  (coverage-type (string-ascii 64))
  (base-premium-rate uint)
  (max-coverage uint)
  (risk-multiplier uint)
)
  (begin
    (asserts! (is-eq tx-sender (var-get admin-address)) ERR-NOT-AUTHORIZED)
    (asserts! (<= base-premium-rate u20) ERR-INVALID-AMOUNT) ;; Max 20% premium rate
    (map-set coverage-types 
      { coverage-type: coverage-type }
      { base-premium-rate: base-premium-rate, max-coverage: max-coverage, risk-multiplier: risk-multiplier, is-active: true })
    (ok true)
  )
)

(define-public (deposit-to-pool (amount uint))
  (begin
    (asserts! (> amount u0) ERR-INVALID-AMOUNT)
    (try! (stx-transfer? amount tx-sender (as-contract tx-sender)))
    (var-set insurance-pool-balance (+ (var-get insurance-pool-balance) amount))
    (ok true)
  )
)

;; Core insurance functions
(define-public (create-policy 
  (coverage-amount uint)
  (coverage-type (string-ascii 64))
  (duration-days uint)
  (risk-score uint)
)
  (let (
    (policy-id (+ (var-get policy-counter) u1))
    (current-time burn-block-height)
    (end-date (+ current-time (* duration-days u86400)))
    (premium-calculation (try! (calculate-premium coverage-amount coverage-type risk-score)))
    (coverage-info (unwrap! (map-get? coverage-types { coverage-type: coverage-type }) ERR-INVALID-POLICY))
  )
    (begin
      (asserts! (and (>= coverage-amount MIN-POLICY-AMOUNT) (<= coverage-amount (get max-coverage coverage-info))) ERR-INVALID-AMOUNT)
      (asserts! (get is-active coverage-info) ERR-INVALID-POLICY)
      (asserts! (<= risk-score u100) ERR-INVALID-AMOUNT)
      
      ;; Collect premium
      (try! (stx-transfer? premium-calculation tx-sender (as-contract tx-sender)))
      
      ;; Create policy
      (map-set insurance-policies
        { policy-id: policy-id }
        {
          policyholder: tx-sender,
          coverage-amount: coverage-amount,
          premium-amount: premium-calculation,
          start-date: current-time,
          end-date: end-date,
          policy-status: POLICY-STATUS-ACTIVE,
          coverage-type: coverage-type,
          risk-score: risk-score,
          last-premium-payment: current-time
        })
      
      ;; Update statistics
      (var-set policy-counter policy-id)
      (var-set total-premiums-collected (+ (var-get total-premiums-collected) premium-calculation))
      (var-set insurance-pool-balance (+ (var-get insurance-pool-balance) premium-calculation))
      
      ;; Update policyholder stats
      (try! (update-policyholder-stats tx-sender u1 u1 u0 u0))
      
      (ok policy-id)
    )
  )
)

(define-public (file-claim 
  (policy-id uint)
  (breach-id uint)
  (claim-amount uint)
  (severity-level uint)
)
  (let (
    (claim-id (+ (var-get claim-counter) u1))
    (current-time burn-block-height)
    (processing-deadline (+ current-time VERIFICATION-GRACE-PERIOD))
    (policy-data (unwrap! (map-get? insurance-policies { policy-id: policy-id }) ERR-POLICY-NOT-FOUND))
  )
    (begin
      (asserts! (is-eq tx-sender (get policyholder policy-data)) ERR-NOT-AUTHORIZED)
      (asserts! (is-policy-valid policy-id) ERR-POLICY-NOT-ACTIVE)
      (asserts! (<= claim-amount (get coverage-amount policy-data)) ERR-INVALID-AMOUNT)
      (asserts! (and (>= severity-level u1) (<= severity-level u10)) ERR-INVALID-CLAIM)
      
      (map-set claim-records
        { claim-id: claim-id }
        {
          policy-id: policy-id,
          claimant: tx-sender,
          breach-id: breach-id,
          claim-amount: claim-amount,
          severity-multiplier: severity-level,
          claim-timestamp: current-time,
          processing-deadline: processing-deadline,
          claim-status: CLAIM-STATUS-PENDING,
          verification-score: u0,
          payout-amount: u0
        })
      
      (var-set claim-counter claim-id)
      
      ;; Update policy claims count
      (try! (increment-policy-claims policy-id))
      
      (ok claim-id)
    )
  )
)

(define-public (process-verified-claim (claim-id uint) (verification-score uint))
  (let (
    (claim-data (unwrap! (map-get? claim-records { claim-id: claim-id }) ERR-CLAIM-NOT-FOUND))
    (policy-data (unwrap! (map-get? insurance-policies { policy-id: (get policy-id claim-data) }) ERR-POLICY-NOT-FOUND))
    (payout-amount (unwrap! (calculate-payout-amount claim-id) ERR-INVALID-CLAIM))
    (current-time burn-block-height)
  )
    (begin
      (asserts! (is-eq tx-sender (var-get admin-address)) ERR-NOT-AUTHORIZED)
      (asserts! (is-eq (get claim-status claim-data) CLAIM-STATUS-PENDING) ERR-CLAIM-ALREADY-PROCESSED)
      (asserts! (>= verification-score u70) ERR-INVALID-BREACH-VERIFICATION) ;; Minimum 70% verification
      (asserts! (<= payout-amount (var-get insurance-pool-balance)) ERR-INSUFFICIENT-FUNDS)
      
      ;; Update claim status and verification score
      (map-set claim-records
        { claim-id: claim-id }
        (merge claim-data {
          claim-status: CLAIM-STATUS-APPROVED,
          verification-score: verification-score,
          payout-amount: payout-amount
        }))
      
      ;; Execute payout
      (try! (execute-payout claim-id payout-amount (get claimant claim-data)))
      
      (ok payout-amount)
    )
  )
)

(define-public (execute-payout (claim-id uint) (amount uint) (recipient principal))
  (let (
    (current-time burn-block-height)
    (net-amount (- amount CLAIM-PROCESSING-FEE))
  )
    (begin
      (asserts! (is-eq tx-sender (var-get admin-address)) ERR-NOT-AUTHORIZED)
      (asserts! (>= (var-get insurance-pool-balance) amount) ERR-INSUFFICIENT-FUNDS)
      
      ;; Transfer funds
      (try! (as-contract (stx-transfer? net-amount tx-sender recipient)))
      
      ;; Record payout
      (map-set payout-history
        { payout-id: claim-id }
        {
          claim-id: claim-id,
          recipient: recipient,
          amount: net-amount,
          payout-timestamp: current-time,
          transaction-hash: 0x00, ;; Simplified - would contain actual tx hash
          payout-method: "stx-transfer"
        })
      
      ;; Update claim status
      (let (
        (claim-data (unwrap! (map-get? claim-records { claim-id: claim-id }) ERR-CLAIM-NOT-FOUND))
      )
        (map-set claim-records
          { claim-id: claim-id }
          (merge claim-data { claim-status: CLAIM-STATUS-PAID }))
      )
      
      ;; Update pool balance and statistics
      (var-set insurance-pool-balance (- (var-get insurance-pool-balance) amount))
      (var-set total-payouts-made (+ (var-get total-payouts-made) net-amount))
      
      ;; Update policyholder stats
      (try! (update-policyholder-stats recipient u0 u0 u1 net-amount))
      
      (ok net-amount)
    )
  )
)

;; Private helper functions
(define-private (update-policyholder-stats (holder principal) (new-policies uint) (new-active uint) (new-claims uint) (received-amount uint))
  (let (
    (current-stats (default-to 
      { total-policies: u0, active-policies: u0, total-claims: u0, total-received: u0, risk-rating: u50 }
      (map-get? policyholder-stats { policyholder: holder })))
  )
    (map-set policyholder-stats
      { policyholder: holder }
      {
        total-policies: (+ (get total-policies current-stats) new-policies),
        active-policies: (+ (get active-policies current-stats) new-active),
        total-claims: (+ (get total-claims current-stats) new-claims),
        total-received: (+ (get total-received current-stats) received-amount),
        risk-rating: (calculate-risk-rating holder current-stats new-claims received-amount)
      })
    (ok true)
  )
)

(define-private (calculate-risk-rating (holder principal) (stats {total-policies: uint, active-policies: uint, total-claims: uint, total-received: uint, risk-rating: uint}) (new-claims uint) (received-amount uint))
  (let (
    (total-claims (+ (get total-claims stats) new-claims))
    (total-policies (get total-policies stats))
    (claim-frequency (if (> total-policies u0) (/ (* total-claims u100) total-policies) u0))
  )
    (if (> (if (< (+ u30 claim-frequency) u10) u10 (+ u30 claim-frequency)) u100) u100 (if (< (+ u30 claim-frequency) u10) u10 (+ u30 claim-frequency)))
  )
)

(define-private (increment-policy-claims (policy-id uint))
  (let (
    (current-count (default-to 
      { total-claims: u0, paid-claims: u0, total-paid-amount: u0 }
      (map-get? policy-claims-count { policy-id: policy-id })))
  )
    (map-set policy-claims-count
      { policy-id: policy-id }
      (merge current-count { total-claims: (+ (get total-claims current-count) u1) }))
    (ok true)
  )
)

(define-public (renew-policy (policy-id uint) (duration-days uint))
  (let (
    (policy-data (unwrap! (map-get? insurance-policies { policy-id: policy-id }) ERR-POLICY-NOT-FOUND))
    (current-time burn-block-height)
    (new-end-date (+ current-time (* duration-days u86400)))
    (renewal-premium (try! (calculate-premium (get coverage-amount policy-data) (get coverage-type policy-data) (get risk-score policy-data))))
  )
    (begin
      (asserts! (is-eq tx-sender (get policyholder policy-data)) ERR-NOT-AUTHORIZED)
      
      ;; Collect renewal premium
      (try! (stx-transfer? renewal-premium tx-sender (as-contract tx-sender)))
      
      ;; Update policy
      (map-set insurance-policies
        { policy-id: policy-id }
        (merge policy-data {
          end-date: new-end-date,
          policy-status: POLICY-STATUS-ACTIVE,
          last-premium-payment: current-time,
          premium-amount: renewal-premium
        }))
      
      ;; Update statistics
      (var-set total-premiums-collected (+ (var-get total-premiums-collected) renewal-premium))
      (var-set insurance-pool-balance (+ (var-get insurance-pool-balance) renewal-premium))
      
      (ok true)
    )
  )
)

