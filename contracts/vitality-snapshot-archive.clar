;; vitality-snapshot-archive

;; System error response codes
(define-constant ERR_MISSING_RECORD (err u301))
(define-constant ERR_DUPLICATE_RECORD (err u302))
(define-constant ERR_INVALID_INPUT_SIZE (err u303))
(define-constant ERR_NUMERIC_OUT_OF_RANGE (err u304))
(define-constant ERR_UNAUTHORIZED_ACCESS (err u305))
(define-constant ERR_INVALID_PHYSICIAN (err u306))
(define-constant ERR_ADMIN_ONLY (err u300))
(define-constant ERR_MALFORMED_LABELS (err u307))
(define-constant ERR_PERMISSION_DENIED (err u308))

;; Total record counter variable
(define-data-var total-record-count uint u0)

(define-constant contract-deployer tx-sender)

;; Validation helper for record existence
(define-private (does-record-exist (record-id uint))
  (is-some (map-get? patient-record-store { record-id: record-id }))
)


;; Primary data structure for patient records
(define-map patient-record-store
  { record-id: uint }
  {
    patient-name: (string-ascii 64),
    assigned-physician: principal,
    access-counter: uint,
    creation-block: uint,
    diagnosis-notes: (string-ascii 128),
    medical-labels: (list 10 (string-ascii 32))
  }
)

;; Access control mapping structure
(define-map access-control-list
  { record-id: uint, authorized-user: principal }
  { has-access: bool }
)


;; Single label validation helper
(define-private (is-label-valid (medical-label (string-ascii 32)))
  (and 
    (> (len medical-label) u0)
    (< (len medical-label) u33)
  )
)

;; Label collection validation helper
(define-private (are-labels-valid (label-list (list 10 (string-ascii 32))))
  (and
    (> (len label-list) u0)
    (<= (len label-list) u10)
    (is-eq (len (filter is-label-valid label-list)) (len label-list))
  )
)

;; Physician ownership verification helper
(define-private (is-physician-owner (record-id uint) (physician principal))
  (match (map-get? patient-record-store { record-id: record-id })
    record-data (is-eq (get assigned-physician record-data) physician)
    false
  )
)

;; Access count retrieval helper
(define-private (get-access-count (record-id uint))
  (default-to u0
    (get access-counter
      (map-get? patient-record-store { record-id: record-id })
    )
  )
)


;; Generate audit trail for record access
(define-public (create-audit-log 
  (record-id uint) 
  (log-type (string-ascii 32))
  (requester-id (string-ascii 64))
  (security-tier uint)
)
  (let
    (
      (record-data (unwrap! (map-get? patient-record-store { record-id: record-id }) ERR_MISSING_RECORD))
      (current-physician (get assigned-physician record-data))
      (current-count (get access-counter record-data))
      (record-age (get creation-block record-data))
    )
    ;; Validate audit parameters
    (asserts! (does-record-exist record-id) ERR_MISSING_RECORD)
    (asserts! (or (is-eq current-physician tx-sender) (is-eq contract-deployer tx-sender)) ERR_UNAUTHORIZED_ACCESS)
    (asserts! (> (len log-type) u0) ERR_INVALID_INPUT_SIZE)
    (asserts! (< (len log-type) u33) ERR_INVALID_INPUT_SIZE)
    (asserts! (> (len requester-id) u31) ERR_INVALID_INPUT_SIZE)
    (asserts! (< (len requester-id) u65) ERR_INVALID_INPUT_SIZE)
    (asserts! (and (>= security-tier u1) (<= security-tier u5)) ERR_NUMERIC_OUT_OF_RANGE)

    ;; Update access counter
    (map-set patient-record-store
      { record-id: record-id }
      (merge record-data { 
        access-counter: (+ current-count u1)
      })
    )

    (ok { 
      audit-generated: true,
      vault-key: record-id,
      responsible-medic: current-physician,
      audit-requester: tx-sender,
      total-access-count: (+ current-count u1),
      vault-age-blocks: (- block-height record-age),
      compliance-level: security-tier,
      audit-timestamp: block-height,
      security-status: "verified"
    })
  )
)

;; Update patient identity with verification
(define-public (update-patient-identity 
  (record-id uint) 
  (updated-name (string-ascii 64))
  (verification-code (string-ascii 64))
  (auth-level uint)
)
  (let
    (
      (existing-record (unwrap! (map-get? patient-record-store { record-id: record-id }) ERR_MISSING_RECORD))
      (current-physician (get assigned-physician existing-record))
      (current-name (get patient-name existing-record))
    )
    ;; Validate identity update parameters
    (asserts! (does-record-exist record-id) ERR_MISSING_RECORD)
    (asserts! (is-eq current-physician tx-sender) ERR_UNAUTHORIZED_ACCESS)
    (asserts! (> (len updated-name) u0) ERR_INVALID_INPUT_SIZE)
    (asserts! (< (len updated-name) u65) ERR_INVALID_INPUT_SIZE)
    (asserts! (> (len verification-code) u31) ERR_INVALID_INPUT_SIZE)
    (asserts! (< (len verification-code) u65) ERR_INVALID_INPUT_SIZE)
    (asserts! (and (>= auth-level u1) (<= auth-level u10)) ERR_NUMERIC_OUT_OF_RANGE)
    (asserts! (not (is-eq current-name updated-name)) ERR_DUPLICATE_RECORD)

    ;; Apply identity update
    (map-set patient-record-store
      { record-id: record-id }
      (merge existing-record { 
        patient-name: updated-name,
        access-counter: (+ (get access-counter existing-record) u1)
      })
    )
    (ok { 
      identity-updated: true, 
      verification-level: auth-level,
      update-timestamp: block-height,
      hash-verified: true
    })
  )
)

;; Update medical labels with validation
(define-public (update-labels 
  (record-id uint) 
  (updated-labels (list 10 (string-ascii 32)))
  (change-reason (string-ascii 64))
)
  (let
    (
      (existing-record (unwrap! (map-get? patient-record-store { record-id: record-id }) ERR_MISSING_RECORD))
      (current-physician (get assigned-physician existing-record))
      (existing-labels (get medical-labels existing-record))
    )
    ;; Validate label update parameters
    (asserts! (does-record-exist record-id) ERR_MISSING_RECORD)
    (asserts! (is-eq current-physician tx-sender) ERR_UNAUTHORIZED_ACCESS)
    (asserts! (are-labels-valid updated-labels) ERR_MALFORMED_LABELS)
    (asserts! (> (len change-reason) u0) ERR_INVALID_INPUT_SIZE)
    (asserts! (< (len change-reason) u65) ERR_INVALID_INPUT_SIZE)
    (asserts! (not (is-eq existing-labels updated-labels)) ERR_DUPLICATE_RECORD)

    ;; Apply label update
    (map-set patient-record-store
      { record-id: record-id }
      (merge existing-record { 
        medical-labels: updated-labels,
        access-counter: (+ (get access-counter existing-record) u1)
      })
    )
    (ok { 
      tokens-updated: true, 
      new-token-count: (len updated-labels),
      modification-timestamp: block-height 
    })
  )
)

;; Establish time-limited access permission
(define-public (grant-timed-access 
  (record-id uint) 
  (recipient principal)
  (permission-tier uint)
  (expiry-block uint)
)
  (let
    (
      (record-data (unwrap! (map-get? patient-record-store { record-id: record-id }) ERR_MISSING_RECORD))
      (current-physician (get assigned-physician record-data))
    )
    ;; Validate timed access parameters
    (asserts! (does-record-exist record-id) ERR_MISSING_RECORD)
    (asserts! (is-eq current-physician tx-sender) ERR_UNAUTHORIZED_ACCESS)
    (asserts! (not (is-eq recipient tx-sender)) ERR_PERMISSION_DENIED)
    (asserts! (and (>= permission-tier u1) (<= permission-tier u5)) ERR_NUMERIC_OUT_OF_RANGE)
    (asserts! (> expiry-block block-height) ERR_NUMERIC_OUT_OF_RANGE)
    (asserts! (< expiry-block (+ block-height u144000)) ERR_NUMERIC_OUT_OF_RANGE)

    ;; Grant timed access
    (map-set access-control-list
      { record-id: record-id, authorized-user: recipient }
      { has-access: true }
    )

    ;; Update access counter
    (map-set patient-record-store
      { record-id: record-id }
      (merge record-data { 
        access-counter: (+ (get access-counter record-data) u1)
      })
    )
    (ok { access-granted: true, expiration-block: expiry-block })
  )
)

;; Create new patient health record
(define-public (create-patient-record 
  (patient-name (string-ascii 64))
  (access-counter uint)
  (diagnosis-notes (string-ascii 128))
  (medical-labels (list 10 (string-ascii 32)))
)
  (let
    (
      (new-record-id (+ (var-get total-record-count) u1))
    )
    ;; Input validation checks
    (asserts! (> (len patient-name) u0) ERR_INVALID_INPUT_SIZE)
    (asserts! (< (len patient-name) u65) ERR_INVALID_INPUT_SIZE)
    (asserts! (> access-counter u0) ERR_NUMERIC_OUT_OF_RANGE)
    (asserts! (< access-counter u1000000000) ERR_NUMERIC_OUT_OF_RANGE)
    (asserts! (> (len diagnosis-notes) u0) ERR_INVALID_INPUT_SIZE)
    (asserts! (< (len diagnosis-notes) u129) ERR_INVALID_INPUT_SIZE)
    (asserts! (are-labels-valid medical-labels) ERR_MALFORMED_LABELS)

    ;; Insert new record into storage
    (map-insert patient-record-store
      { record-id: new-record-id }
      {
        patient-name: patient-name,
        assigned-physician: tx-sender,
        access-counter: access-counter,
        creation-block: block-height,
        diagnosis-notes: diagnosis-notes,
        medical-labels: medical-labels
      }
    )

    ;; Grant creator initial access
    (map-insert access-control-list
      { record-id: new-record-id, authorized-user: tx-sender }
      { has-access: true }
    )

    ;; Increment global counter
    (var-set total-record-count new-record-id)
    (ok new-record-id)
  )
)

;; Change physician assigned to record
(define-public (reassign-physician (record-id uint) (new-physician principal))
  (let
    (
      (existing-record (unwrap! (map-get? patient-record-store { record-id: record-id }) ERR_MISSING_RECORD))
    )
    ;; Verify record existence and ownership
    (asserts! (does-record-exist record-id) ERR_MISSING_RECORD)
    (asserts! (is-eq (get assigned-physician existing-record) tx-sender) ERR_UNAUTHORIZED_ACCESS)

    ;; Update physician assignment
    (map-set patient-record-store
      { record-id: record-id }
      (merge existing-record { assigned-physician: new-physician })
    )
    (ok true)
  )
)

;; Update diagnosis notes with verification
(define-public (update-diagnosis 
  (record-id uint) 
  (updated-notes (string-ascii 128))
  (verification-block uint)
)
  (let
    (
      (existing-record (unwrap! (map-get? patient-record-store { record-id: record-id }) ERR_MISSING_RECORD))
      (current-physician (get assigned-physician existing-record))
    )
    ;; Validate diagnosis update parameters
    (asserts! (does-record-exist record-id) ERR_MISSING_RECORD)
    (asserts! (is-eq current-physician tx-sender) ERR_UNAUTHORIZED_ACCESS)
    (asserts! (> (len updated-notes) u0) ERR_INVALID_INPUT_SIZE)
    (asserts! (< (len updated-notes) u129) ERR_INVALID_INPUT_SIZE)
    (asserts! (>= verification-block (get creation-block existing-record)) ERR_NUMERIC_OUT_OF_RANGE)
    (asserts! (<= verification-block block-height) ERR_NUMERIC_OUT_OF_RANGE)

    ;; Apply diagnosis update
    (map-set patient-record-store
      { record-id: record-id }
      (merge existing-record { 
        diagnosis-notes: updated-notes,
        access-counter: (+ (get access-counter existing-record) u1)
      })
    )
    (ok true)
  )
)

