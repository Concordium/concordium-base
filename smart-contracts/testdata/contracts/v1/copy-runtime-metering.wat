;; Contract with function compiling to many copy operations.

(module

  ;; Init

  (func (export "init_copy_metering") (param i64) (result i32)
    (i32.add (i32.const 0) (i32.const 0)) ;; Successful init
  )

  ;; Receive

  (func (export "copy_metering.loop_local_set") (param i64) (result i32)
    (local i64 i32)
    (loop $loop
      (local.set 1 (i64.const 123))
      (local.set 1 (i64.const 123))
      (local.set 1 (i64.const 123))
      (local.set 1 (i64.const 123))
      (local.set 1 (i64.const 123))
      (local.set 1 (i64.const 123))
      (local.set 1 (i64.const 123))
      (local.set 1 (i64.const 123))
      (local.set 1 (i64.const 123))
      (local.set 1 (i64.const 123))

      local.get 2
      i32.const 1
      i32.add
      local.set 2

      local.get 2
      i32.const 10
      i32.lt_s
      br_if $loop
    )
    (i32.add (i32.const 0) (i32.const 0)) ;; Successful receive
  )

  (memory 1)
)
