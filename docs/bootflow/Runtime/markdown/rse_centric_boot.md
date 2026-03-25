# RSE-Centric boot

## Introduction

The RSE-centric boot describes a flow where the RSE replaces some
bootloaders later in the system. There are both architectural and security
reasons why this might be desirable. Architecturally:

-   It allows removing later stage bootloaders, lowering firmware
    complexity.
-   It allows for systems where all firmware is loaded from a single
    RSE-attached flash
    -   This is particularly useful if a private RSE flash is required
        for providing PSA storage or fTPM services via RSE at runtime.

From the security viewpoint:

-   It improves fault injection protection, since operations are
    performed by the RSE which has hardware countermeasures.
-   It allows for centralization of cryptographic code in the RSE, which
    has hardware side-channel countermeasures.
-   It gives increased guarantees that the measurement of the images is
    correct, as the RSE does not need to trust the other PE to submit
    the correct measurement.

RSE-centric boot can be conceptually split into two distinct operations,
with the difference being whether the RSE is loading the image based on
its own internal logic, or whether it is being requested to load an
image via an MHU message (or similar). This can be further subdivided temporally
into operations which occur before and after the RSE runtime is initialized.

Henceforth, the RSE loading an image at a time of its choosing before the RSE
runtime is initialized (used frequently for SCP images, for example) will be
referred to as **RSE Driven Boot (RDB)**. This method is used for loading the
RSE runtime image, so is mandatory.

The RSE being triggered to load an image by another Processing Element (PE) in
the system will be referred to as **RSE Serviced Boot (RSB)**^[This is a bad
name, ideas?]

RSB is never performed before the RSE runtime has been initialized.

In the RSE Runtime, RSB is provided by two services, each contained inside a
secure partition.

* The **RSE Image Verification Service** allows a caller to
  provide an image to the RSE to load. This is intended to load images where the
  image source is outside the RSE (for example, in the AP flash).
* The **RSE Bootloader Service** allows a caller to load an image which is
  provided by the RSE (for example, in an RSE-attached flash which cannot be
  accessed by the caller).

The RSE Bootloader Service can also optionally load a set of images
when the partition is initialized. This is similar to the **RSE Driven
Boot** but differs in the timing of the image loading in the RSE
boot cycle.

Given that the two new RSE runtime partitions are loading and verifying
images, the boot measurements for these images MUST be stored in the existing
**RSE Measured Boot** partition.

## RSE Driven Boot (RDB)

RSE Driven Boot is already implemented (in BL2) and widely used. In simple
cases, it can be used to load all images in the system. It is not always
triggered entirely by the RSE, some level of signalling is possible (for
example, the SCP doorbell message to indicate the AP can now be loaded).
However:

-   RSE-driven boot cannot load further images after it has finished; for
        that, the RSE must be reset. This is particularly an issue for Firmware
        Live Activation.
-   RDB can only load a pre-set amount of images, defined at build time. Modifying
    the images to load requires an update of the code implementing RDB.
-   Images must be packaged and signed in a specified format (currently,
    the format that MCUBoot requires and it's packaging scripts produce)
    -   This could be extended to, or replaced by other formats.
        For example the TF-A BL2 format could be adopted, but
        would require a relatively large amount of engineering time.
-   Firmware-upgrade flows must be the same as used by the RSE runtime.
-   The RSE must have access to the storage where the image is located
    -   And if the storage is a bus primary (such as UFS2), the RSE must
        use a staging area where the bus primary has access to write (as
        a bus primary outside the RSE subsystem cannot write into the
        RSE subsystem).

### Diagram

![Runtime bootflow sequence diagram](../diagrams/image1.png){ height=90% }

## RSE Image Verification Service (RIV)

The RSE image verification service would be implemented as a runtime
secure partition with a ``psa_call`` interface over MHU. When called, it
performs (in order):

1.  Image copying to the provided load address (potentially utilising
    the DMA350). This is checked against pre-provided bounds for the
    image ID. Note that this differs from the **RSE Bootloader Service** in
    that we only perform a simple ``memcpy`` and do not load the image
    from any flash storage.
2.  Verification of the image via one or more chains of signatures, NV counters
    or hash locks.
4.  In-place image measurement using crypto hardware acceleration, which is
    then stored in the RSE measured boot partition via the
    ``tfm_measured_boot_extend_measurement`` function.
5.  Output of the measurements to the caller, in order that the caller can
    update a TPM event log

Compared to the RDB, the RIV:

-   Can be triggered at any time when the RSE runtime is loaded
-   Can load arbitrary amounts of images
-   Does not prescribe a particular image format
    -   Does not perform any FWU / image selection logic, allowing the caller to
        select format and implement any FWU logic
    -   Must have the measurement metadata (for example, the image version)
        input by the caller
-   Is storage agnostic, as the caller must load the image from storage
    initially
    -   Eliminates need for staging area in systems where the storage is a bus
        initiator
    -   Could be used for network boot

The RIV has the following benefits for other PEs compared to using their
own bootloaders

-   Allows cryptographic verification using RSE algorithms
    -   Provides the option for single-point Post-Quantum crypto upgrade
        -   Means we don't have to over-allocate resources in other
            parts of the system to cope with ML-DSA memory size
            increases (for example)
    -   Provides RSE FI protections for image signature verification
-   Allows measurement of the image after the load has been performed
    -   Means that the RSE does not have to trust the PE to submit
        the correct measurements, reducing possible attack surface
-   Provides FI protections where individual checks in AP might be
    skipped

Depending on the capabilities of the other PE in the system, the RIV
might also provide

-   Improved cryptographic verification performance on systems lacking
    hardware cryptographic acceleration (likely only SCP / MCP)
-   Improved image copy performance on system lacking a DMA

### Diagram

![RSE image verification flow diagram](../diagrams/riv.png){ height=90% }

### RIV limitations

Because the parameters are supplied by the caller, the RSE must
inherently trust those parameters. This means that RIV is inherently
lower-security than RDB, but it is still higher security than the other
PE performing the loading. We still trust the code running on the PE
because of the secure boot chain, so this seems to be an acceptable
level of security.

RIV cannot be used as the sole bootloader in the system, because RDB
is required to load at least the RSE runtime.

### API

The proposed RIV partition contains a single entry-point.

```
!include`startLine=61, endLine=67` lib/ext/tf-m-extras/repo/partitions/rse_image_verification/interface/include/rse_image_verification_api.h
```

* ``image`` and ``image_len`` is the pointer to the image, and the size of the
  image.
* ``destination`` and ``destination_size`` are the pointers to the memory the
  image should be loaded into, and the size of that memory. If ``destination == image``,
  then the image will be verified only and not copied to the ``destination`` location.
* ``boot_measurement`` is a pointer to a ``struct rse_image_verification_boot_measurement_t`` object
* of size ``boot_measurement_len``. This is populated by the RIV partition and
  filled size returned via ``boot_measurement_size``. This can be ``NULL`` in which
  case the image will not be measured.
* ``verification_data``
  is a buffer containing a ``struct
  rse_image_verification_data_t``. ``verification_data_size`` is the size of that
  buffer. ``verification_data_size`` MUST be at least ``4``, in order than
  ``verification_data`` can contain a valid ``struct
  rse_image_verification_data_t`` (in the case of ``verification_data_size ==
  4``, it contains no chains).

#### ``struct rse_image_verification_data_t``
is the structure containing the data required to verify the image. It contains:

```
!include`startLine=105, endLine=107` lib/ext/tf-m-extras/repo/partitions/rse_image_verification/interface/include/rse_image_verification_defs.h
```

* ``chains_amount``, the amount (not size) of chains in the object
* ``chains``, an object containing the chains. Note that each chain
  is of variable size, so parsing of the previous chain is required to recover
  the start address of the next chain. Chains will be contiguous in memory,
  with no padding between them

The implementation MUST check that the value passed in the ``verification_data_len``
matches the combined sizes of the chains after parsing them.

#### ``struct rse_image_verification_chain_t``
is the object which describes a single chain. It contains:

```
!include`startLine=93, endLine=102` lib/ext/tf-m-extras/repo/partitions/rse_image_verification/interface/include/rse_image_verification_defs.h
```

* ``chain_size``, the size of the entire chain object (used in the parsing of
  the ``struct rse_image_verification_chains_t`` to find the next chain).
* ``signing_policy``, whether or not signature verification is enforced
  when verifying this image:

  * ``IMAGE_MUST_BE_SIGNED`` means that the image verification must be
    successful in order for the verification service to continue
  * ``IMAGE_MIGHT_BE_SIGNED`` means that the verification service can continue
    even if the signature verification fails. The boot measurement will only
    be recorded if the signature verification is successful

* ``nv_counter``, a ``struct nv_counter_verification_info_t`` object containing
  information about the root NV counter. In the case that the ``size`` field
  of the ``nv_counter`` is ``0``, then this field is ignored and no NV counter
  is used when the chain is verified.

* ``root_key_id``, the PSA key ID of the root key stored in the RSE. This is
  either a Root Of Trust Public Key (ROTPK) or a hash of a ROTPK which was
  included with the image. Note that in each case, the root MUST be stored
  inside the RSE, so the parameter passed is just an ID used to identify which
  root key to use. The ID is used to refer to a PSA builtin key ID, from which
  the type of the root can be interpreted based on the metadata of the key.
* ``first_signature_size``, the size of the _first_ signature in the chain.
* ``first_signature``, a ``uint8_t`` object containing the _first_ signature in the
  chain, it is of size ``first_signature_size``. In some verification types,
  this can be zero-size. The type of this signature is inferred either from:

  * The ``alg`` of the first signature in the chain, if ``chain_size`` is not ``0``.
  * The PSA key metadata of the root if the chain size is ``0``.

  Verifications using a PSA hash ``alg`` only (not a signature algorithm)
  do not require signatures, as the hash value is treated as the key, and must have
  ``signature_size`` 0.
* ``chain_links`` is an array of ``struct rse_image_verification_chain_link_t``s.
  Its size can be computed from ``chain_size - first_signature_size +
  sizeof(struct rse_image_verification_chain_t)``.
  Each chain link is variable size, so parsing of the previous link
  is required to recover the start address of the next link.

#### ``struct rse_image_verification_chain_link_t``
is the object which describes a single link. It contains:

```
!include`startLine=71, endLine=80` lib/ext/tf-m-extras/repo/partitions/rse_image_verification/interface/include/rse_image_verification_defs.h
```

* ``alg`` is the algorithm used to verify chain link, or equivalently the type of the key:

  * If ``alg`` maps to a hash algorithm - verification of a
    hash of the input against the key (in this case, a hash value).
  * If ``alg`` maps to a signing algorithm - verification of the
    signature of the hash of the input using the key.

* ``type`` is the type of the key provided by this chain link (in the
  ``key_offset_in_chain_data`` location):

  * `IMAGE_VERIFICATION_KEY_TYPE_HASH` means that this is a hash and
    not a key. Used when ``alg`` is a hash algorithm and not a signature
    algorithm.
  * ``IMAGE_VERIFICATION_KEY_TYPE_RAW`` means the key is stored in raw bytes within
    the ``chain_data``.
  * ``IMAGE_VERIFICATION_KEY_TYPE_DER`` means the key is stored in ASN.1 DER format
    within the ``chain_data``.

* ``nv_counter`` is a ``struct nv_counter_verification_info_t`` object containing
  information about the NV counter used to protect the validation of this chain
  link. In the case that the ``size`` field
  of the ``nv_counter`` is ``0``, then this field is ignored and no NV counter
  is used when the chain is verified.

* ``key_offset_in_chain_data`` is the offset of the key in the chain data.
* ``key_size`` is the size of the key in the chain data.
* ``chain_signature_size`` is the size of the signature.
* ``chain_data_size`` is the size of the data which contains the key, which will
  become the input data for the next chain verification.
* ``chain_signature`` is the signature value used for verifying the
  previous link in the chain.
* ``chain_data`` is the data which contains the key, which will become the
  input data for the next chain verification.

#### ``struct nv_counter_verification_info_t``
is the object describing the NV counter used for protection of the image or
root chain. It contains:

```
!include`startLine=64, endLine=69` lib/ext/tf-m-extras/repo/partitions/rse_image_verification/interface/include/rse_image_verification_defs.h
```

* ``offset_in_image``, the offset of the NV counter in the image or chain data.
* ``size``, the size of the NV counter field in the image. If this
  size field is 0, the NV counter is not validated.
* ``format``, the format of the NV counter in the image:

  * ``RSE_NV_COUNTER_LITTLE_ENDIAN`` means the NV counter buffer should be
    interpreted as a ``nv_counter_size``-byte little-endian integer.
  * ``RSE_NV_COUNTER_BIG_ENDIAN`` means the NV counter buffer should be
    interpreted as a ``nv_counter_size``-byte big-endian integer.

* ``id``, the ID of the NV counter inside the RSE to validate the
  counter value against.

#### ``struct rse_boot_verification_chain_measurement_t``
is the object describing the measurement data for the chain to be used later
to create the ``struct rse_boot_measurement_value_t`` which is returned to the caller
(and stored in the RSE measured boot service). It contains:

```
!include`startLine=83, endLine=90` lib/ext/tf-m-extras/repo/partitions/rse_image_verification/interface/include/rse_image_verification_defs.h
```

* ``root_hash``, the hash of the ``chain_data`` of the final link in the chain, or
  the ``image`` itself if the chain size is ``0``
* ``intermediate_hashes``, the hash of each ``chain_data`` along with the size of the
  hash.

### Authentication mechanism

In order to authenticate the image, the following procedure is performed:

1. Hash the image buffer
2. For each chain in the ``verification_data``:
    a. Set the ``hash_to_be_verified`` to this hash of the ``image`` buffer
    b. Set the ``signature_to_be_verified`` to the ``first_signature`` parameter
    c. Get the value of the NV counter using ``nv_counter.offset_in_image`` to
       find the ``nv_counter`` in the ``input_data`` and both ``nv_counter_format``
       and ``nv_counter_size`` to determine the value.
    d. If ``nv_counter.size != 0`` validate that the value of the nv counter
       at offset ``nv_counter.offset_in_image`` is greater than or equal to the
       RSE NV counter specified by ``nv_counter.id``.
    e. For each element in the chain (can be skipped if chain is 0-size):
        i.  Set up the key from the ``chain_data`` element using the offset and
            size specified by ``key_offset_in_chain_data`` and ``key_size``, and the
            type and algorithm specified by ``type`` and ``alg``.
        ii. If ``nv_counter.size != 0`` validate that the value of the nv counter
            at offset ``nv_counter.offset_in_image`` is greater than or equal to the
            RSE NV counter specified by ``nv_counter.id``.
        iii. Validate the ``hash_to_be_verified`` against
            ``signature_to_be_verified`` using the key (and the algorithm it is
            specified for).
        iv. Set ``signature_to_be_verified`` in the chain data to the
              ``chain_signature`` of size ``chain_signature_size``
        v.  Set ``input_data`` to the ``chain_data`` buffer, and set the
             ``hash_to_be_verified`` to the hash of this buffer.
    f.  Validate the ``hash_to_be_verified`` using the key specified by the
        ``root_key_id`` based on the type metadata of that key in the RSE crypto
        service. Either:
        i.   A symmetric signature based on a key stored in OTP or derived
             from one
        ii.  An asymmetric signature based on a key stored in OTP or derived
             from one
        iii. (Most commonly) a comparison to a hash value loaded from OTP
             into an unstructed type PSA keyslot
    h. If all signature validations succeeded, create a
       ``struct rse_boot_verification_chain_measurement_t`` for this chain
       containing the root and intermediate hashes
3. If any chains which had ``must_sign`` failed verification, erase the image and
   return failure
4. For each chain which had all signature validations succeed:
    a. Record the measurement of the image hash into the RSE measured boot
       service, into the slot specified by ``boot_measurement->measurement_slot``, including the
       ``sw_type`` and ``sw_version``, with the hash of the root key (unless it is
       already a hash) being the primary signer ID and the other signing keys in
       the chain as extension signer IDs. This is via the ``tfm_measured_boot_extend_measurement``
       function into the measured boot service.
5. Create the ``struct rse_boot_measurement_value_t``
    using the ``struct rse_boot_verification_chain_measurement_t``s
   produced by any chains
   which successfully verified all signatures.
6. Return the ``struct rse_boot_measurement_t`` along with a success code.

#### Example: MCUBoot with embedded public key

* ``image`` points to the underlying image and the protected TLV
  portions of the header and the trailer
* ``first_signature`` is the extracted and converted ECDSA signature in raw
  format

* Amount of chains is 1
*  Chain 0:
    *   Chain size is 1
    *   Chain element 0:
        * ``key_offset_in_chain_data`` is 0, ``key_size`` is ``chain_data_size``
          (the MCUBoot embedded ECDSA key in ASN.1 DER format)
        * ``alg`` is ``PSA_ALG_ECDSA(PSA_ALG_SHA_256)``
        * ``type`` is ``IMAGE_VERIFICATION_KEY_TYPE_DER``
        * ``chain_signature_size`` is 0 as the root is a hash-lock
        * ``chain_data`` is the MCUBoot embedded ECDSA key in ASN.1 DER format
        * ``nv_counter`` is the MCUBoot embedded NV counter in the TLV area
    *   ``root_key_id``:
        * Is the ID of a hash of the CM ROTPK which is stored in OTP and
          loaded into an unstructured PSA keyslot
        * Doesn't require a signature since this is a hash-lock

#### TF-A BL31 certificate chain

[Example BL31 chain of trust](https://github.com/ARM-software/arm-trusted-firmware/blob/000fe221b859ee82a4e2f8bf2c96f0086a772c89/docs/design/auth-framework.rst#example-the-bl31-chain-of-trust)

* ``image`` points to the BL31 image
* ``first_signature_size`` is ``0`` since the first chain element is a hash lock
* Amount of chains is 1
* Chain 0:
    *   Chain size is 3
    *   Chain element 0:
        *   ``key_offset_in_chain_data`` is the parsed offset in the
            ``soc_fw_content_cert`` X.509 cert of the BL31 hash,
        *   ``alg`` is ``PSA_ALG_SHA_256``
        *   ``type`` is ``IMAGE_VERIFICATION_KEY_TYPE_HASH``
        *   ``chain_signature`` is ``soc_fw_content_cert.img_auth_methods[0].sig``
        *   ``chain_data`` is the entire ``soc_fw_content_cert`` X.509 certificate
    *   Chain element 1:
        *   ``key_offset_in_chain_data`` is the parsed offset in the
            ``soc_fw_key_cert`` X.509 cert of the ``soc_fw_content_cert`` public key,
        *   ``alg`` is ``PSA_ALG_SHA_256``
        *   ``type`` is ``IMAGE_VERIFICATION_KEY_TYPE_HASH``
        *   ``chain_signature`` is ``soc_fw_key_cert.img_auth_methods[0].sig``
        *   ``chain_data`` is the entire ``soc_fw_key_cert`` X.509 certificate
    *   Chain element 2:
        *   ``key_offset_in_chain_data`` is the parsed offset in the
            ``trusted_key_cert`` X.509 cert of the ``soc_fw_key_cert`` public key,
        *   ``alg`` is ``PSA_ALG_SHA_256``
        *   ``type`` is ``IMAGE_VERIFICATION_KEY_TYPE_HASH``
        *   ``chain_signature`` is ``trusted_key_cert.img_auth_methods[0].sig``
        *   ``chain_data`` is the entire ``trusted_key_cert`` X.509 certificate
    *   ``root_key_id``:
        *   Is the ID of the CM ROTPK which is stored in OTP and loaded
            into a PSA keyslot
    *   This can be trivially converted to using a key hash in RSE instead
        of a full key by adding an extra chain step similar to MCUBoot

#### [``stm32-rproc``](https://wiki.st.com/stm32mpu/wiki/How_to_protect_the_coprocessor_firmware#stm32-rproc_compatible_property)
with public key stored in RSE as described in this diagram:

![`stm32-rproc` example diagram](../diagrams/image2.png)

*   ``image`` points to the load segment
*   ``first_signature_size`` is ``0`` since the first chain element is a hash lock
* Amount of chains is 1
* Chain 0:
    *   Chain size is 1
    *   Chain element 0:
        *   ``key_offset_in_chain_data`` is the offset in the element hash table
            in the TLV section (calculated by caller), ``key_size`` is the size
            of the hash
        *   ``alg`` is the ``psa_algorithm_t`` used to hash the image
        *   ``type`` is ``IMAGE_VERIFICATION_KEY_TYPE_HASH``
        *   ``chain_signature`` is the Signature section
        *   ``chain_data`` is the header + TLV sections
    *   ``root_key_id``:
        *   Is an ECDSA public key stored in RSE
        *   Validates the signature section against hash of the header+TLV
            sections
    *   This can be trivially converted to using a key hash in RSE instead
        of a full key by adding an extra chain step similar to MCUBoot
    *   This seems to have a performance issue, since we verify the
        signature on the hash table multiple times when loading multiple
        sections

### IOVEC mapping

The 4 IOVECs that are available in an FF-M call are mapped to the parameters of
``rse_verify_and_load_image`` as follows:

0.
    * ``ptr = image``
    * ``size = image_len``
    * Input
    * Should be memory-mapped

1.
    * ``ptr = verification_data``
    * ``size = verification_data_len``
    * Input

2.
    * ``ptr = boot_measurement``
    * ``size = boot_measurement_len``
    * Input/Output
    * ``boot_measurement_size`` set to return size of output IOVEC

3.
    * ``ptr = destination``
    * ``size = destination_len``
    * Input

### Performance considerations

The RIV service MAY skip the copy if the ``image`` pointer matches the
``destination`` pointer

The RIV service MAY cache intermediate verification results. If it performs this
caching, it MUST:

* Cache only successful validations
* Store both the hash and the key (or key hash in the case of large keys)
* Verify the hash and the key against the operation before accepting
* Verify that keys referred to by ``root_key_id``s have not changed since
  the value was cached
* Validate NV counter values as normal

If the RSE has non-volatile storage (in the form of local flash), the
intermediate verification results MAY be cached between for an unlimited time.

## RSE Bootloader Service (RBS)

The RSE Bootloader Service is distinct RSE secure partition.
It differs from the RSE Image Verification Service in that it is designed to
load images from RSE attached flash or other NV storage local to the RSE. It is also
responsible for verifying the loaded images.

External callers into the RBS request image loading using the image UUID. An alternative
path is available should callers wish to specify the location of the image within their memory
space. This is distinct from the **RSE Image Verification Service** in that the caller does not
require knowledge of the image format and can instead just pass the raw image buffer. Note that
that with both possible code paths, the caller must provide the image UUID given that some
RBS internals MAY rely on it for image processing.

The RBS will then perform (in order):

1. Determine the location of the image within the flash
2. Parse the image to determine the location it should be loaded to
3. Configure the RSE ATU regions based on the image UUID. Note that image load address
  (and other required metadata) are hardcoded into the RBS
4. Load the image into that location in memory
5. Perform verification checks on the image (hash, signature and optionally NV counters)
    and store the measurement values in the RSE measured boot partition
6. Return the measurements to the caller, in order that the caller can
    update a TPM event log


### Platform HAL

The RBS platform HAL allows the RBS to determine the offset of the image in the flash and
perform and pre/post load steps for the image. The platform HAL can also optionally provide a list
of initial UUIDs for the RBS to load on partition initialization.

### Backends

The RBS can support multiple backends. Only one backend is in use at any one time and this
is chosen at build time.

Each of the RBS backends contains a minimal API which allows the frontend to request it to load
and verify an image. When verifying the image, the backend MUST store the boot measurement
in the RSE measured boot partition.

The API is designed in such a way that existing image loading libraries can be easily plugged into
the RBS, specifically MCUBoot.

An alternative backend to MCUBoot is to make use of the **RSE Image Verification
Service** to verify the image. In this case, the backend would first load the image from the flash.
It would then need to have knowledge of the image format in order to parse the image to obtain
the parameters to the RIV.

### API

#### ``rse_bootload_load_image``
is the most commonly used entrypoint to the RBS:

```
!include`startLine=49, endLine=51` lib/ext/tf-m-extras/repo/partitions/rse_bootloader_service/interface/include/rse_bootloader_service_api.h
```

* ``uuid`` is the UUID of the image to load.
* ``boot_measurement`` is the buffer into which the boot measurement output will be
  stored. It has length ``boot_measurement_len`` and the filled size will be returned
  in ``boot_measurement_size``.

#### ``rse_bootloader_load_image_from_buffer``
is an additional entrypoint to the RBS, with additional ``image`` and ``image_len``
arguments. As discussed previously, the external caller MAY provide a pointer
to the buffer containing
the image it wishes to load (along with the UUID).
Note this is not the expected usage, as in general the **RSE
Image Verification Service** will be used for this purpose:

```
!include`startLine=65, endLine=69` lib/ext/tf-m-extras/repo/partitions/rse_bootloader_service/interface/include/rse_bootloader_service_api.h
```

* ``image`` is a pointer to the buffer containing the image to load.
* ``image_len`` is the length of the image to load.
* ``uuid`` is the UUID of the image contained in ``image``. This allows the HAL
  to perform pre and post load steps as with ``rse_bootloader_load_image``.
* ``boot_measurement`` is the buffer into which the boot measurement output will be
  stored. It has length ``boot_measurement_len`` and the filled size will be returned
  in ``boot_measurement_size``.

#### Platform HAL

##### ``rse_bootloader_hal_get_initial_load_list``
is called
to obtain an initial list of images to load from the platform.
This will be called on partition initialization and each of these
images will then be loaded:

```
!include`startLine=43, endLine=45` lib/ext/tf-m-extras/repo/partitions/rse_bootloader_service/rse_bootloader_service_hal.h
```

* ``uuids`` receives the array of UUIDs to load.
* ``uuid_amount`` receives the number of UUIDs in the array.

##### ``rse_bootloader_hal_pre_load``
is called before loading the image:

```
!include`startLine=57, endLine=59` lib/ext/tf-m-extras/repo/partitions/rse_bootloader_service/rse_bootloader_service_hal.h
```

* ``uuid`` is the UUID of the image being loaded.

##### ``rse_bootloader_hal_get_flash_parameters``
is called to obtain the image offset in the flash and its size:

```
!include`startLine=68, endLine=69` lib/ext/tf-m-extras/repo/partitions/rse_bootloader_service/rse_bootloader_service_hal.h
```

* ``uuid`` is the UUID of the image being loaded.
* ``offset`` receives the offset of the flash area which contains the image.
* ``size`` receives the size of the flash area which contains the image.

##### ``rse_bootloader_hal_post_load``
  is called after the image is loaded using
``rse_bootloader_backend_load_image`` or
``rse_bootloader_backend_load_image_from_buffer``:

```
!include`startLine=78, endLine=79` lib/ext/tf-m-extras/repo/partitions/rse_bootloader_service/rse_bootloader_service_hal.h
```

* ``uuid`` is the UUID of the image being loaded.

#### Backend

##### ``rse_bootloader_backend_load_image``
is the most commonly used function:

```
!include`startLine=54, endLine=60` lib/ext/tf-m-extras/repo/partitions/rse_bootloader_service/rse_bootloader_service_backend.h
```

* ``uuid`` is the UUID of the image to load.
* ``flash_offset`` is the value of ``offset`` returned from ``rse_bootloader_hal_get_flash_parameters``.
* ``flash_size`` is the value of ``size`` returned from ``rse_bootloader_hal_get_flash_parameters``.
* ``boot_measurement`` is the buffer into which the boot measurement output will be
  stored. It has length ``boot_measurement_len`` and the filled size will be returned
  in ``boot_measurement_size``.

This triggers the backend to load the image from the flash to the location determine
by the image metadata (this is image format specific). After that the RBS backend
MUST perform verification checks on the image. As previously discussed, this
can be via existing libraries (such as MCUBoot), or the RBS MAY call into the RIV
to perform verification.

The ``boot_measurement`` must be populated and additionally, the measurement
itself MUST be recorded into the RSE measured boot partition.

##### ``rse_bootloader_backend_load_image_from_buffer``
has a similar function signature, but instead
of the ``flash_offset`` and ``flash_size`` parameters,
it contains ``image`` and ``image_len``:

```
!include`startLine=74, endLine=80` lib/ext/tf-m-extras/repo/partitions/rse_bootloader_service/rse_bootloader_service_backend.h
```

* ``image`` is a pointer to the image to load. The image will be copied from this location
  instead of read from flash.
* ``image_len`` is the length of the image in the ``image`` buffer.

### Sequence Diagram

![RSE bootloader service interaction diagram](../diagrams/rse_bootloader_service.png){ height=90% }

### Example Backends

#### MCUBoot
can be used as a backend to the RBS. This would allow images to be compatible
between BL2 (which uses MCUBoot) and the RBS. Its integration is more
straightforward than other backends and easily combines flash loading
and image verification.

The MCUBoot backend is used in a similar manner
as RSE BL2, The required flash backend functions (such as
``flash_area_id_from_multi_image_slot`` and ``flash_area_open``)
are provided by the RBS backend. This is configured so
that MCUBoot loads the image from the offset provided to
the backend when ``rse_bootloader_backend_load_image`` is called.

An alternative implementation of ``boot_save_shared_data`` will be
required so that the backend can store the boot measurements into
the measured boot partition using the
``tfm_measured_boot_extend_measurement`` function
and also to allow the measurements to be returned to the caller
of the RBS.

#### RSE Image Verification Service
is another potential backend. This would make use of the
RIV for image verification and would require additional
implementation of flash loading functionality.
