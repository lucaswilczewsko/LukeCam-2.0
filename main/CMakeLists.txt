idf_component_register(
    SRCS "main.c" "lc_util.c" "lc_config.c" "lc_audit.c" "lc_auth.c" "lc_tls.c" "lc_wifi.c"
         "lc_camera.c" "lc_storage.c" "lc_motion.c" "lc_events.c" "lc_avi.c" "lc_recorder.c"
         "lc_ota.c" "lc_http.c" "lc_api.c" "lc_led.c"
    INCLUDE_DIRS "."
    EMBED_TXTFILES "fw_sign_pub.pem"
    REQUIRES esp_wifi esp_netif esp_event nvs_flash esp_http_server esp_https_server esp_http_client
             esp-tls mbedtls json fatfs sdmmc esp_driver_sdmmc app_update esp_timer esp_driver_gpio
             esp_driver_tsens esp_driver_uart esp_driver_rmt esp_app_format
)

if(NOT CMAKE_BUILD_EARLY_EXPANSION)
    # Web portal: gzip each file at build time and embed it in the firmware.
    set(WEB_DIR ${CMAKE_CURRENT_LIST_DIR}/../web)
    foreach(f index.html app.js app.css favicon.svg)
        string(REPLACE "." "_" sym ${f})
        set(out ${CMAKE_CURRENT_BINARY_DIR}/${sym}.gz)
        add_custom_command(OUTPUT ${out}
            COMMAND gzip -9 -n -c ${WEB_DIR}/${f} > ${out}
            DEPENDS ${WEB_DIR}/${f}
            COMMENT "gzip web/${f}")
        target_add_binary_data(${COMPONENT_LIB} ${out} BINARY DEPENDS ${out})
    endforeach()
endif()

# snprintf() is always size-bounded; names are validated before use.
target_compile_options(${COMPONENT_LIB} PRIVATE -Wno-format-truncation)
