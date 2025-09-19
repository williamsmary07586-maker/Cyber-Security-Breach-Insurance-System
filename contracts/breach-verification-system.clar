;; Breach Verification System Contract
;; Automated verification of security incidents using multiple data sources
;; This contract handles multi-source incident verification, evidence collection, and breach impact assessment

;; Define constants
(define-constant CONTRACT-OWNER tx-sender)
(define-constant MIN-VERIFICATION-SOURCES u2)
(define-constant MAX-VERIFICATION-SOURCES u10)
(define-constant VERIFICATION-TIMEOUT u7200) ;; 2 hours in seconds
(define-constant MIN-CONSENSUS-THRESHOLD u70) ;; 70% consensus required
(define-constant CRITICAL-BREACH-THRESHOLD u8)

;; Error constants
(define-constant ERR-NOT-AUTHORIZED (err u200))
(define-constant ERR-INVALID-BREACH-ID (err u201))
(define-constant ERR-BREACH-ALREADY-EXISTS (err u202))
(define-constant ERR-INVALID-EVIDENCE (err u203))
(define-constant ERR-VERIFICATION-TIMEOUT (err u204))
(define-constant ERR-INSUFFICIENT-CONSENSUS (err u205))
(define-constant ERR-INVALID-IMPACT-SCORE (err u206))
(define-constant ERR-BREACH-NOT-FOUND (err u207))
(define-constant ERR-ALREADY-VERIFIED (err u208))
(define-constant ERR-INVALID-VERIFIER (err u209))
(define-constant ERR-DUPLICATE-VERIFICATION (err u210))

;; Data variables
(define-data-var admin-address principal tx-sender)
(define-data-var breach-counter uint u0)
(define-data-var verification-threshold uint MIN-CONSENSUS-THRESHOLD)
(define-data-var total-breaches-reported uint u0)
(define-data-var total-breaches-verified uint u0)
(define-data-var total-false-positives uint u0)

;; Status constants
(define-constant STATUS-PENDING "pending")
(define-constant STATUS-VERIFYING "verifying")
(define-constant STATUS-VERIFIED "verified")
(define-constant STATUS-REJECTED "rejected")
(define-constant STATUS-EXPIRED "expired")

;; Define data maps
(define-map breach-reports
  { breach-id: uint }
  {
    reporter: principal,
    target-entity: (string-ascii 128),
    breach-type: (string-ascii 64),
    severity-level: uint,
    reported-timestamp: uint,
    initial-evidence: (string-ascii 256),
    status: (string-ascii 16),
    verification-deadline: uint,
    impact-score: uint
  }
)

(define-map verification-evidence
  { breach-id: uint, evidence-id: uint }
  {
    verifier: principal,
    evidence-type: (string-ascii 32),
    evidence-data: (string-ascii 512),
    confidence-level: uint,
    timestamp: uint,
    verification-score: uint
  }
)

(define-map verifier-responses
  { breach-id: uint, verifier: principal }
  {
    is-verified: bool,
    confidence-score: uint,
    response-timestamp: uint,
    evidence-count: uint
  }
)

(define-map authorized-verifiers
  { verifier-address: principal }
  {
    is-authorized: bool,
    reputation-score: uint,
    total-verifications: uint,
    accuracy-rate: uint
  }
)

(define-map verification-consensus
  { breach-id: uint }
  {
    total-verifiers: uint,
    positive-verifications: uint,
    negative-verifications: uint,
    consensus-score: uint,
    final-status: (string-ascii 16),
    consensus-timestamp: uint
  }
)

(define-map breach-impact-assessment
  { breach-id: uint }
  {
    affected-systems: uint,
    data-records-compromised: uint,
    estimated-damage: uint,
    recovery-time-estimate: uint,
    breach-vector: (string-ascii 64)
  }
)

;; Initialize contract
(begin
  (map-set authorized-verifiers 
    { verifier-address: tx-sender } 
    { is-authorized: true, reputation-score: u100, total-verifications: u0, accuracy-rate: u100 })
)

;; Read-only functions
(define-read-only (get-breach-report (breach-id uint))
  (map-get? breach-reports { breach-id: breach-id })
)

(define-read-only (get-verification-evidence (breach-id uint) (evidence-id uint))
  (map-get? verification-evidence { breach-id: breach-id, evidence-id: evidence-id })
)

(define-read-only (get-verifier-response (breach-id uint) (verifier principal))
  (map-get? verifier-responses { breach-id: breach-id, verifier: verifier })
)

(define-read-only (get-verification-consensus (breach-id uint))
  (map-get? verification-consensus { breach-id: breach-id })
)

(define-read-only (get-breach-impact (breach-id uint))
  (map-get? breach-impact-assessment { breach-id: breach-id })
)

(define-read-only (is-verifier-authorized (verifier-address principal))
  (default-to false (get is-authorized (map-get? authorized-verifiers { verifier-address: verifier-address })))
)

(define-read-only (get-verifier-stats (verifier-address principal))
  (map-get? authorized-verifiers { verifier-address: verifier-address })
)

(define-read-only (get-breach-statistics)
  {
    total-reported: (var-get total-breaches-reported),
    total-verified: (var-get total-breaches-verified),
    total-false-positives: (var-get total-false-positives),
    verification-rate: (if (> (var-get total-breaches-reported) u0) 
                        (/ (* (var-get total-breaches-verified) u100) (var-get total-breaches-reported)) 
                        u0)
  }
)

(define-read-only (calculate-breach-severity (breach-id uint))
  (let (
    (breach-data (unwrap! (map-get? breach-reports { breach-id: breach-id }) (err "breach-not-found")))
    (impact-data (map-get? breach-impact-assessment { breach-id: breach-id }))
  )
    (ok (match impact-data
      impact-info
        {
          base-severity: (get severity-level breach-data),
          impact-multiplier: (if (> (if (< (/ (get affected-systems impact-info) u10) u1) u1 (/ (get affected-systems impact-info) u10)) u3) u3 (if (< (/ (get affected-systems impact-info) u10) u1) u1 (/ (get affected-systems impact-info) u10))),
          final-severity: (if (> (* (get severity-level breach-data) (/ (get estimated-damage impact-info) u1000)) u10) u10 (* (get severity-level breach-data) (/ (get estimated-damage impact-info) u1000)))
        }
      { base-severity: (get severity-level breach-data), impact-multiplier: u1, final-severity: (get severity-level breach-data) }
    ))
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

(define-public (authorize-verifier (verifier-address principal) (reputation-score uint))
  (begin
    (asserts! (is-eq tx-sender (var-get admin-address)) ERR-NOT-AUTHORIZED)
    (asserts! (<= reputation-score u100) ERR-INVALID-IMPACT-SCORE)
    (map-set authorized-verifiers 
      { verifier-address: verifier-address }
      { is-authorized: true, reputation-score: reputation-score, total-verifications: u0, accuracy-rate: u100 })
    (ok true)
  )
)

(define-public (revoke-verifier (verifier-address principal))
  (begin
    (asserts! (is-eq tx-sender (var-get admin-address)) ERR-NOT-AUTHORIZED)
    (map-set authorized-verifiers 
      { verifier-address: verifier-address }
      { is-authorized: false, reputation-score: u0, total-verifications: u0, accuracy-rate: u0 })
    (ok true)
  )
)

(define-public (update-verification-threshold (new-threshold uint))
  (begin
    (asserts! (is-eq tx-sender (var-get admin-address)) ERR-NOT-AUTHORIZED)
    (asserts! (and (>= new-threshold u50) (<= new-threshold u100)) ERR-INVALID-IMPACT-SCORE)
    (var-set verification-threshold new-threshold)
    (ok true)
  )
)

;; Core breach verification functions
(define-public (report-breach 
  (target-entity (string-ascii 128))
  (breach-type (string-ascii 64))
  (severity-level uint)
  (initial-evidence (string-ascii 256))
)
  (let (
    (breach-id (+ (var-get breach-counter) u1))
    (current-time burn-block-height)
    (verification-deadline (+ current-time VERIFICATION-TIMEOUT))
  )
    (begin
      (asserts! (and (>= severity-level u1) (<= severity-level u10)) ERR-INVALID-IMPACT-SCORE)
      
      (map-set breach-reports 
        { breach-id: breach-id }
        {
          reporter: tx-sender,
          target-entity: target-entity,
          breach-type: breach-type,
          severity-level: severity-level,
          reported-timestamp: current-time,
          initial-evidence: initial-evidence,
          status: STATUS-PENDING,
          verification-deadline: verification-deadline,
          impact-score: u0
        })
      
      (var-set breach-counter breach-id)
      (var-set total-breaches-reported (+ (var-get total-breaches-reported) u1))
      
      (ok breach-id)
    )
  )
)

(define-public (submit-verification-evidence 
  (breach-id uint)
  (evidence-id uint)
  (evidence-type (string-ascii 32))
  (evidence-data (string-ascii 512))
  (confidence-level uint)
)
  (let (
    (current-time burn-block-height)
    (breach-data (unwrap! (map-get? breach-reports { breach-id: breach-id }) ERR-BREACH-NOT-FOUND))
    (verifier-stats (unwrap! (map-get? authorized-verifiers { verifier-address: tx-sender }) ERR-INVALID-VERIFIER))
  )
    (begin
      (asserts! (get is-authorized verifier-stats) ERR-NOT-AUTHORIZED)
      (asserts! (< current-time (get verification-deadline breach-data)) ERR-VERIFICATION-TIMEOUT)
      (asserts! (<= confidence-level u100) ERR-INVALID-EVIDENCE)
      
      (map-set verification-evidence
        { breach-id: breach-id, evidence-id: evidence-id }
        {
          verifier: tx-sender,
          evidence-type: evidence-type,
          evidence-data: evidence-data,
          confidence-level: confidence-level,
          timestamp: current-time,
          verification-score: (calculate-verification-score confidence-level (get reputation-score verifier-stats))
        })
      
      (ok evidence-id)
    )
  )
)

(define-public (submit-verification-response 
  (breach-id uint)
  (is-verified bool)
  (confidence-score uint)
)
  (let (
    (current-time burn-block-height)
    (breach-data (unwrap! (map-get? breach-reports { breach-id: breach-id }) ERR-BREACH-NOT-FOUND))
    (existing-response (map-get? verifier-responses { breach-id: breach-id, verifier: tx-sender }))
  )
    (begin
      (asserts! (is-verifier-authorized tx-sender) ERR-NOT-AUTHORIZED)
      (asserts! (< current-time (get verification-deadline breach-data)) ERR-VERIFICATION-TIMEOUT)
      (asserts! (<= confidence-score u100) ERR-INVALID-EVIDENCE)
      (asserts! (is-none existing-response) ERR-DUPLICATE-VERIFICATION)
      
      (map-set verifier-responses
        { breach-id: breach-id, verifier: tx-sender }
        {
          is-verified: is-verified,
          confidence-score: confidence-score,
          response-timestamp: current-time,
          evidence-count: u1
        })
      
      ;; Update verifier statistics
      (try! (update-verifier-stats tx-sender))
      
      ;; Check if consensus can be calculated
      (try! (try-calculate-consensus breach-id))
      
      (ok true)
    )
  )
)

(define-public (assess-breach-impact 
  (breach-id uint)
  (affected-systems uint)
  (data-records-compromised uint)
  (estimated-damage uint)
  (recovery-time-estimate uint)
  (breach-vector (string-ascii 64))
)
  (let (
    (breach-data (unwrap! (map-get? breach-reports { breach-id: breach-id }) ERR-BREACH-NOT-FOUND))
  )
    (begin
      (asserts! (is-verifier-authorized tx-sender) ERR-NOT-AUTHORIZED)
      
      (map-set breach-impact-assessment
        { breach-id: breach-id }
        {
          affected-systems: affected-systems,
          data-records-compromised: data-records-compromised,
          estimated-damage: estimated-damage,
          recovery-time-estimate: recovery-time-estimate,
          breach-vector: breach-vector
        })
      
      ;; Update breach impact score in main report
      (try! (update-breach-impact-score breach-id))
      
      (ok true)
    )
  )
)

;; Private helper functions
(define-private (calculate-verification-score (confidence uint) (reputation uint))
  (/ (* confidence reputation) u100)
)

(define-private (update-verifier-stats (verifier-address principal))
  (let (
    (current-stats (unwrap! (map-get? authorized-verifiers { verifier-address: verifier-address }) ERR-INVALID-VERIFIER))
  )
    (begin
      (map-set authorized-verifiers 
        { verifier-address: verifier-address }
        (merge current-stats {
          total-verifications: (+ (get total-verifications current-stats) u1)
        }))
      (ok true)
    )
  )
)

(define-private (try-calculate-consensus (breach-id uint))
  (let (
    (breach-data (unwrap! (map-get? breach-reports { breach-id: breach-id }) ERR-BREACH-NOT-FOUND))
    (current-time burn-block-height)
  )
    (begin
      ;; This is a simplified consensus calculation
      ;; In production, you'd iterate through all verifier responses
      (let (
        (consensus-data (calculate-consensus-data breach-id))
      )
        (if (>= (get consensus-score consensus-data) (var-get verification-threshold))
          (finalize-verification breach-id STATUS-VERIFIED)
          (if (> current-time (get verification-deadline breach-data))
            (finalize-verification breach-id STATUS-EXPIRED)
            (ok true)
          )
        )
      )
    )
  )
)

(define-private (calculate-consensus-data (breach-id uint))
  ;; Simplified consensus calculation
  ;; Returns mock data - in production would aggregate all responses
  {
    total-verifiers: u3,
    positive-verifications: u2,
    negative-verifications: u1,
    consensus-score: u67
  }
)

(define-private (finalize-verification (breach-id uint) (final-status (string-ascii 16)))
  (let (
    (current-time burn-block-height)
    (breach-data (unwrap! (map-get? breach-reports { breach-id: breach-id }) ERR-BREACH-NOT-FOUND))
  )
    (begin
      ;; Update breach status
      (map-set breach-reports 
        { breach-id: breach-id }
        (merge breach-data { status: final-status }))
      
      ;; Update statistics
      (if (is-eq final-status STATUS-VERIFIED)
        (var-set total-breaches-verified (+ (var-get total-breaches-verified) u1))
        (var-set total-false-positives (+ (var-get total-false-positives) u1))
      )
      
      (ok true)
    )
  )
)

(define-private (update-breach-impact-score (breach-id uint))
  (let (
    (breach-data (unwrap! (map-get? breach-reports { breach-id: breach-id }) ERR-BREACH-NOT-FOUND))
    (impact-data (map-get? breach-impact-assessment { breach-id: breach-id }))
  )
    (match impact-data
      impact-info
        (let (
          (calculated-impact (if (> (/ (+ (get affected-systems impact-info) (/ (get data-records-compromised impact-info) u1000)) u2) u10) u10 (/ (+ (get affected-systems impact-info) (/ (get data-records-compromised impact-info) u1000)) u2)))
        )
          (map-set breach-reports 
            { breach-id: breach-id }
            (merge breach-data { impact-score: calculated-impact }))
          (ok true)
        )
      (ok true)
    )
  )
)

