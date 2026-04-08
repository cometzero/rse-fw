Side-channel countermeasures
============================

<!-- docs_anchor:side_channel_countermeasures_section:start -->
Secret handling countermeasures
----------------------------

* Any Bus parity or DCLS alarms MUST be connected to SAM alarms.

### Fault Injection countermeasures

* Secrets used for encryption or signing MUST be copied only by bus initiators
  protected by Dual-Core LockStep (DCLS).
* Secrets used for encryption or signing MUST only be copied over busses
  protected by partity or other error-correction hardware.
* Secrets used for decryption or verification MAY be protected in the same way.
* Secret operations SHOULD use software fault injection countermeasures.

### Power and EM side-channel countermeasures

* Secrets MUST be copied in the largest block possible.
* The order of the block copies in a secret copy MUST be randomized.
* Secrets copies SHOULD NOT include intermediate copies.

### Timing side-channel countermeasures

* Secrets MUST be compared by constant-time functions.
* Secrets MUST be copied by constant-time functions.

AES countermeasures
-------------------

* AES hardware MUST connect any hardware countermeasure alarms to the SAM.

### Fault Injection countermeasures

* AES implementations MUST implement one of the following (which can both either
  be on a per-round or a per-operation basis):
    * Double-encrypt and compare results
    * Encrypt-then-decrypt and compare to plaintext
* AES implementations SHOULD use software fault injection countermeasures
  within the driver.

### Power and EM side-channel countermeasures

* AES implementations must include dummy rounds, inserted at random into the
  encryption and decryption operations.
* AES implementations must include masking of intermediate values.
    * If double-encrypt and compare is implemented, the two operations MUST use
      different masks.

### Timing side-channel countermeasures

* AES operations MUST be constant-time

KDF countermeasures
---------------------

* Key derivation hardware MUST connect any hardware countermeasure alarms to the
  SAM.

### Fault Injection countermeasures

* KDF implementations MUST implement Double-encrypt and compare results (which
  can both either be on a per-round or a per-operation basis)
* KDF implementations SHOULD use software fault injection countermeasures
  within the driver.

### Power and EM side-channel countermeasures

* KDF implementations must include dummy rounds, inserted at random into the
  encryption and decryption operations.
* KDF implementations must include masking of intermediate values.
    * If double-encrypt and compare is implemented, the two operations MUST use
      different masks.

### Timing side-channel countermeasures

* KDF operations MUST be constant-time

ECDSA countermeasures
---------------------

* ECDSA hardware MUST connect any hardware countermeasure alarms to the SAM.

### Fault Injection countermeasures

* ECDSA implementations MUST include integrity checks on in-use curve parameters
* ECDSA implementations MUST include checks that any input, output or
  intermediate points are valid curve points.
* ECDSA implementations SHOULD use software fault injection countermeasures
  within the driver.

### Power and EM side-channel countermeasures

* ECDSA sign implementations MUST use projective coordinates with randomized `z`
  coordinates
* ECDSA sign implementations MUST use lookup tables to perform windowed point
  multiplication.
* ECDSA sign implementations MUST perform scalar splitting
* ECDSA sign implementations MUST perform scalar blinding

### Timing side-channel countermeasures

* ECDSA sign operations MUST be constant-time

Software fault injection countermeasures
----------------------------------------

The following software fault injection countermeasures SHOULD be used in
security-critical code which is vulnerable to fault injection, for example,
branches into lower-security boot paths, setup of security hardware, or
cryptographic accelerator drivers.

* Critical variables SHOULD use high hamming-weights
* Return values SHOULD use high hamming-weights
* Critical checks SHOULD be performed multiple times
* Random delays SHOULD be inserted before critical operations

These SHOULD be implemented using the ``fih.h`` header library:
* Any variables used for implementing branches SHOULD be of type ``fih_int``
* Any branches should use ``fih_eq`` or ``fih_not_eq``
* Function calls SHOULD use ``FIH_CALL``. Any function called by ``FIH_CALL``
  MUST return using ``FIH_RET``
* Additional delays MAY be inserted using ``fih_delay``

The ``fih.h`` library MUST be configured with the following options:

* ``TFM_FIH_PROFILE_ON``
* ``FIH_ENABLE_DELAY``

It MAY be configured with additional options.
<!-- docs_anchor:side_channel_countermeasures_section:end -->
