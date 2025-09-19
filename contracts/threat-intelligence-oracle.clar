;; Threat Intelligence Oracle Contract
;; Integration with cybersecurity APIs for real-time threat and breach detection
;; This contract manages threat intelligence data, threat level assessments, and historical analysis

;; Define constants
(define-constant CONTRACT-OWNER tx-sender)
(define-constant MAX-THREAT-LEVEL u10)
(define-constant MIN-THREAT-LEVEL u0)
(define-constant MAX-DATA-SOURCES u5)
(define-constant CRITICAL-THRESHOLD u8)

;; Error constants
(define-constant ERR-NOT-AUTHORIZED (err u100))
(define-constant ERR-INVALID-THREAT-LEVEL (err u101))
(define-constant ERR-INVALID-DATA-SOURCE (err u102))
(define-constant ERR-DUPLICATE-SOURCE (err u103))
(define-constant ERR-SOURCE-NOT-FOUND (err u104))
(define-constant ERR-INVALID-TIMESTAMP (err u105))
(define-constant ERR-STALE-DATA (err u106))
(define-constant ERR-INSUFFICIENT-SOURCES (err u107))

;; Data variables
(define-data-var current-threat-level uint u0)
(define-data-var global-threat-score uint u0)
(define-data-var last-update-timestamp uint u0)
(define-data-var active-data-sources uint u0)
(define-data-var admin-address principal tx-sender)
(define-data-var data-freshness-threshold uint u3600) ;; 1 hour in seconds

;; Define data maps
(define-map threat-data-sources
  { source-id: uint }
  {
    source-name: (string-ascii 64),
    threat-level: uint,
    confidence-score: uint,
    last-updated: uint,
    is-active: bool,
    reliability-score: uint
  }
)

(define-map threat-history
  { timestamp: uint }
  {
    threat-level: uint,
    global-score: uint,
    active-sources: uint,
    breach-indicators: uint
  }
)

(define-map breach-patterns
  { pattern-id: uint }
  {
    pattern-type: (string-ascii 32),
    threat-score: uint,
    frequency: uint,
    last-detected: uint
  }
)

(define-map authorized-oracles
  { oracle-address: principal }
  { is-authorized: bool, authorization-level: uint }
)

;; Initialize contract
(begin
  (map-set authorized-oracles { oracle-address: tx-sender } { is-authorized: true, authorization-level: u100 })
)

;; Read-only functions
(define-read-only (get-current-threat-level)
  (var-get current-threat-level)
)

(define-read-only (get-global-threat-score)
  (var-get global-threat-score)
)

(define-read-only (get-last-update)
  (var-get last-update-timestamp)
)

(define-read-only (get-active-sources-count)
  (var-get active-data-sources)
)

(define-read-only (get-data-source (source-id uint))
  (map-get? threat-data-sources { source-id: source-id })
)

(define-read-only (get-threat-history (timestamp uint))
  (map-get? threat-history { timestamp: timestamp })
)

(define-read-only (get-breach-pattern (pattern-id uint))
  (map-get? breach-patterns { pattern-id: pattern-id })
)

(define-read-only (is-oracle-authorized (oracle-address principal))
  (default-to false (get is-authorized (map-get? authorized-oracles { oracle-address: oracle-address })))
)

(define-read-only (is-data-fresh)
  (let ((current-time burn-burn-block-height))
    (< (- current-time (var-get last-update-timestamp)) (var-get data-freshness-threshold))
  )
)

(define-read-only (calculate-threat-assessment)
  (let (
    (threat-level (var-get current-threat-level))
    (global-score (var-get global-threat-score))
    (source-count (var-get active-data-sources))
  )
    {
      threat-level: threat-level,
      global-score: global-score,
      risk-category: (if (>= threat-level CRITICAL-THRESHOLD) "critical" "moderate"),
      confidence: (if (>= source-count u3) "high" "low"),
      recommendation: (if (>= threat-level CRITICAL-THRESHOLD) "immediate-action" "monitor")
    }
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

(define-public (authorize-oracle (oracle-address principal) (level uint))
  (begin
    (asserts! (is-eq tx-sender (var-get admin-address)) ERR-NOT-AUTHORIZED)
    (asserts! (<= level u100) ERR-INVALID-THREAT-LEVEL)
    (map-set authorized-oracles 
      { oracle-address: oracle-address } 
      { is-authorized: true, authorization-level: level })
    (ok true)
  )
)

(define-public (revoke-oracle (oracle-address principal))
  (begin
    (asserts! (is-eq tx-sender (var-get admin-address)) ERR-NOT-AUTHORIZED)
    (map-set authorized-oracles 
      { oracle-address: oracle-address } 
      { is-authorized: false, authorization-level: u0 })
    (ok true)
  )
)

;; Core threat intelligence functions
(define-public (register-data-source 
  (source-id uint) 
  (source-name (string-ascii 64)) 
  (reliability-score uint)
)
  (begin
    (asserts! (is-oracle-authorized tx-sender) ERR-NOT-AUTHORIZED)
    (asserts! (is-none (map-get? threat-data-sources { source-id: source-id })) ERR-DUPLICATE-SOURCE)
    (asserts! (<= reliability-score u100) ERR-INVALID-DATA-SOURCE)
    (map-set threat-data-sources 
      { source-id: source-id }
      {
        source-name: source-name,
        threat-level: u0,
        confidence-score: u0,
        last-updated: u0,
        is-active: true,
        reliability-score: reliability-score
      })
    (var-set active-data-sources (+ (var-get active-data-sources) u1))
    (ok source-id)
  )
)

(define-public (update-threat-data 
  (source-id uint) 
  (threat-level uint) 
  (confidence-score uint)
)
  (let (
    (current-time burn-block-height)
    (source-data (unwrap! (map-get? threat-data-sources { source-id: source-id }) ERR-SOURCE-NOT-FOUND))
  )
    (begin
      (asserts! (is-oracle-authorized tx-sender) ERR-NOT-AUTHORIZED)
      (asserts! (and (>= threat-level MIN-THREAT-LEVEL) (<= threat-level MAX-THREAT-LEVEL)) ERR-INVALID-THREAT-LEVEL)
      (asserts! (<= confidence-score u100) ERR-INVALID-DATA-SOURCE)
      
      ;; Update source data
      (map-set threat-data-sources 
        { source-id: source-id }
        (merge source-data {
          threat-level: threat-level,
          confidence-score: confidence-score,
          last-updated: current-time
        }))
      
      ;; Update global threat assessment
      (try! (update-global-threat-assessment))
      
      ;; Record in history
      (map-set threat-history
        { timestamp: current-time }
        {
          threat-level: (var-get current-threat-level),
          global-score: (var-get global-threat-score),
          active-sources: (var-get active-data-sources),
          breach-indicators: (if (>= threat-level CRITICAL-THRESHOLD) u1 u0)
        })
      
      (var-set last-update-timestamp current-time)
      (ok true)
    )
  )
)

(define-public (report-breach-pattern 
  (pattern-id uint) 
  (pattern-type (string-ascii 32)) 
  (threat-score uint)
)
  (let (
    (current-time burn-block-height)
    (existing-pattern (map-get? breach-patterns { pattern-id: pattern-id }))
  )
    (begin
      (asserts! (is-oracle-authorized tx-sender) ERR-NOT-AUTHORIZED)
      (asserts! (<= threat-score MAX-THREAT-LEVEL) ERR-INVALID-THREAT-LEVEL)
      
      (match existing-pattern
        pattern-data
          (map-set breach-patterns
            { pattern-id: pattern-id }
            (merge pattern-data {
              frequency: (+ (get frequency pattern-data) u1),
              last-detected: current-time
            }))
        
        (map-set breach-patterns
          { pattern-id: pattern-id }
          {
            pattern-type: pattern-type,
            threat-score: threat-score,
            frequency: u1,
            last-detected: current-time
          })
      )
      (ok pattern-id)
    )
  )
)

;; Private helper functions
(define-private (update-global-threat-assessment)
  (let (
    (total-score u0)
    (source-count u0)
  )
    (begin
      ;; Calculate weighted average from all active sources
      ;; This is a simplified calculation - in production, you'd iterate through all sources
      (var-set global-threat-score 
        (calculate-weighted-threat-score))
      
      (var-set current-threat-level 
        (if (> (/ (var-get global-threat-score) u10) MAX-THREAT-LEVEL)
          MAX-THREAT-LEVEL
          (if (< (/ (var-get global-threat-score) u10) MIN-THREAT-LEVEL)
            MIN-THREAT-LEVEL
            (/ (var-get global-threat-score) u10))))
      
      (ok true)
    )
  )
)

(define-private (calculate-weighted-threat-score)
  ;; Simplified calculation - returns a weighted score based on multiple factors
  ;; In production, this would aggregate data from all active sources
  (let (
    (base-score (* (var-get current-threat-level) u10))
    (source-multiplier (if (> (var-get active-data-sources) u5) u5 (var-get active-data-sources)))
  )
    (if (> (* base-score source-multiplier) u100) u100 (* base-score source-multiplier))
  )
)

(define-public (deactivate-data-source (source-id uint))
  (let (
    (source-data (unwrap! (map-get? threat-data-sources { source-id: source-id }) ERR-SOURCE-NOT-FOUND))
  )
    (begin
      (asserts! (is-eq tx-sender (var-get admin-address)) ERR-NOT-AUTHORIZED)
      (asserts! (get is-active source-data) ERR-INVALID-DATA-SOURCE)
      
      (map-set threat-data-sources 
        { source-id: source-id }
        (merge source-data { is-active: false }))
      
      (var-set active-data-sources (- (var-get active-data-sources) u1))
      (ok true)
    )
  )
)

(define-public (emergency-threat-alert (threat-level uint) (alert-message (string-ascii 128)))
  (let (
    (current-time burn-block-height)
  )
    (begin
      (asserts! (is-oracle-authorized tx-sender) ERR-NOT-AUTHORIZED)
      (asserts! (>= threat-level CRITICAL-THRESHOLD) ERR-INVALID-THREAT-LEVEL)
      
      ;; Force update threat level for emergency
      (var-set current-threat-level threat-level)
      (var-set global-threat-score u100)
      (var-set last-update-timestamp current-time)
      
      ;; Log emergency in history
      (map-set threat-history
        { timestamp: current-time }
        {
          threat-level: threat-level,
          global-score: u100,
          active-sources: (var-get active-data-sources),
          breach-indicators: u1
        })
      
      (ok true)
    )
  )
)

