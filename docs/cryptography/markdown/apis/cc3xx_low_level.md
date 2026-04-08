# cc3xx ``low_level_driver`` API

This section documents the semantics of various functions in the cc3xx
``low_level_driver`` API.

## ``cc3xx_init.h``

### ``cc3xx_lowlevel_init``

``` {.c}
!include`snippetStart="/* docs_anchor:cc3xx_lowlevel_init_decl_docs:start */", snippetEnd="/* docs_anchor:cc3xx_lowlevel_init_decl_docs:end */"` platform/ext/target/arm/drivers/cc3xx/repo/vendor/arm/cc3xx/low_level_driver/include/cc3xx_init.h
```

### ``cc3xx_lowlevel_uninit``

``` {.c}
!include`snippetStart="/* docs_anchor:cc3xx_lowlevel_uninit_decl_docs:start */", snippetEnd="/* docs_anchor:cc3xx_lowlevel_uninit_decl_docs:end */"` platform/ext/target/arm/drivers/cc3xx/repo/vendor/arm/cc3xx/low_level_driver/include/cc3xx_init.h
```

## ``cc3xx_dma.h``

### ``cc3xx_lowlevel_dma_remap_region_init``

``` {.c}
!include`snippetStart="/* docs_anchor:cc3xx_lowlevel_dma_remap_region_init_decl_docs:start */", snippetEnd="/* docs_anchor:cc3xx_lowlevel_dma_remap_region_init_decl_docs:end */"` platform/ext/target/arm/drivers/cc3xx/repo/vendor/arm/cc3xx/low_level_driver/include/cc3xx_dma.h
```

### ``cc3xx_lowlevel_dma_burst_restricted_region_init``

``` {.c}
!include`snippetStart="/* docs_anchor:cc3xx_lowlevel_dma_burst_restricted_region_init_decl_docs:start */", snippetEnd="/* docs_anchor:cc3xx_lowlevel_dma_burst_restricted_region_init_decl_docs:end */"` platform/ext/target/arm/drivers/cc3xx/repo/vendor/arm/cc3xx/low_level_driver/include/cc3xx_dma.h
```

## ``cc3xx_aes.h``

### ``cc3xx_lowlevel_aes_init``

``` {.c}
!include`snippetStart="/* docs_anchor:cc3xx_lowlevel_aes_init_decl_docs:start */", snippetEnd="/* docs_anchor:cc3xx_lowlevel_aes_init_decl_docs:end */"` platform/ext/target/arm/drivers/cc3xx/repo/vendor/arm/cc3xx/low_level_driver/include/cc3xx_aes.h
```

### ``cc3xx_lowlevel_aes_get_state``

``` {.c}
!include`snippetStart="/* docs_anchor:cc3xx_lowlevel_aes_get_state_decl_docs:start */", snippetEnd="/* docs_anchor:cc3xx_lowlevel_aes_get_state_decl_docs:end */"` platform/ext/target/arm/drivers/cc3xx/repo/vendor/arm/cc3xx/low_level_driver/include/cc3xx_aes.h
```

### ``cc3xx_lowlevel_aes_set_state``

``` {.c}
!include`snippetStart="/* docs_anchor:cc3xx_lowlevel_aes_set_state_decl_docs:start */", snippetEnd="/* docs_anchor:cc3xx_lowlevel_aes_set_state_decl_docs:end */"` platform/ext/target/arm/drivers/cc3xx/repo/vendor/arm/cc3xx/low_level_driver/include/cc3xx_aes.h
```

### ``cc3xx_lowlevel_aes_set_tag_len``

``` {.c}
!include`snippetStart="/* docs_anchor:cc3xx_lowlevel_aes_set_tag_len_decl_docs:start */", snippetEnd="/* docs_anchor:cc3xx_lowlevel_aes_set_tag_len_decl_docs:end */"` platform/ext/target/arm/drivers/cc3xx/repo/vendor/arm/cc3xx/low_level_driver/include/cc3xx_aes.h
```

### ``cc3xx_lowlevel_aes_set_data_len``

``` {.c}
!include`snippetStart="/* docs_anchor:cc3xx_lowlevel_aes_set_data_len_decl_docs:start */", snippetEnd="/* docs_anchor:cc3xx_lowlevel_aes_set_data_len_decl_docs:end */"` platform/ext/target/arm/drivers/cc3xx/repo/vendor/arm/cc3xx/low_level_driver/include/cc3xx_aes.h
```

### ``cc3xx_lowlevel_aes_set_output_buffer``

``` {.c}
!include`snippetStart="/* docs_anchor:cc3xx_lowlevel_aes_set_output_buffer_decl_docs:start */", snippetEnd="/* docs_anchor:cc3xx_lowlevel_aes_set_output_buffer_decl_docs:end */"` platform/ext/target/arm/drivers/cc3xx/repo/vendor/arm/cc3xx/low_level_driver/include/cc3xx_aes.h
```

### ``cc3xx_lowlevel_aes_update``

``` {.c}
!include`snippetStart="/* docs_anchor:cc3xx_lowlevel_aes_update_decl_docs:start */", snippetEnd="/* docs_anchor:cc3xx_lowlevel_aes_update_decl_docs:end */"` platform/ext/target/arm/drivers/cc3xx/repo/vendor/arm/cc3xx/low_level_driver/include/cc3xx_aes.h
```

### ``cc3xx_lowlevel_aes_update_authed_data``

``` {.c}
!include`snippetStart="/* docs_anchor:cc3xx_lowlevel_aes_update_authed_data_decl_docs:start */", snippetEnd="/* docs_anchor:cc3xx_lowlevel_aes_update_authed_data_decl_docs:end */"` platform/ext/target/arm/drivers/cc3xx/repo/vendor/arm/cc3xx/low_level_driver/include/cc3xx_aes.h
```

### ``cc3xx_lowlevel_aes_finish``

``` {.c}
!include`snippetStart="/* docs_anchor:cc3xx_lowlevel_aes_finish_decl_docs:start */", snippetEnd="/* docs_anchor:cc3xx_lowlevel_aes_finish_decl_docs:end */"` platform/ext/target/arm/drivers/cc3xx/repo/vendor/arm/cc3xx/low_level_driver/include/cc3xx_aes.h
```

### ``cc3xx_lowlevel_aes_uninit``

``` {.c}
!include`snippetStart="/* docs_anchor:cc3xx_lowlevel_aes_uninit_decl_docs:start */", snippetEnd="/* docs_anchor:cc3xx_lowlevel_aes_uninit_decl_docs:end */"` platform/ext/target/arm/drivers/cc3xx/repo/vendor/arm/cc3xx/low_level_driver/include/cc3xx_aes.h
```

## ``cc3xx_kdf.h``

### ``cc3xx_lowlevel_kdf_cmac``

``` {.c}
!include`snippetStart="/* docs_anchor:cc3xx_lowlevel_kdf_cmac_decl_docs:start */", snippetEnd="/* docs_anchor:cc3xx_lowlevel_kdf_cmac_decl_docs:end */"` platform/ext/target/arm/drivers/cc3xx/repo/vendor/arm/cc3xx/low_level_driver/include/cc3xx_kdf.h
```
