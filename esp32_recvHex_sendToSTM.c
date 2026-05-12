/*
=========================================================
SECURE OTA ESP32 -> STM32
ARCHITECTURE

SERVER
  ├── metadata (SHA256 + RSA signature)
  └── /firmware/<chunk>

ESP32
  ├── GET metadata
  ├── GET chunk
  ├── SHA256 realtime update
  ├── RSA verify
  ├── UART line-by-line
  └── COMMIT / ABORT

STM32
  ├── receive HEX line
  ├── flash inactive slot
  └── activate after COMMIT
=========================================================
*/

#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

#include "esp_wifi.h"
#include "esp_event.h"
#include "esp_netif.h"
#include "nvs_flash.h"

#include "esp_log.h"
#include "esp_http_client.h"

#include "driver/uart.h"

#include "mbedtls/sha256.h"
#include "mbedtls/pk.h"
#include "mbedtls/base64.h"

#include "cJSON.h"

#include "esp_mac.h"

// =========================================================
// CONFIG
// =========================================================

#define WIFI_SSID      "Pham Huong"
#define WIFI_PASS      "manh1110@"

#define SERVER_URL     "http://192.168.1.5:5000"

#define UART_PORT      UART_NUM_1
#define UART_TX_PIN    17
#define UART_RX_PIN    16

#define UART_BUF_SIZE  1024

#define CHUNK_SIZE     512

#define ACK_TIMEOUT_MS 50
#define LINE_RETRY_MAX 3

#define MAX_LINE_SIZE  512

static const char *TAG = "SECURE_OTA";

#define DEVICE_ID "NODE_001"
char g_firmware_version[16] = "0.0.0";

int stm32_start_ota();
int stm32_set_version(const char *version);
// =========================================================
// PUBLIC KEY
// =========================================================

static const char *PUBLIC_KEY_PEM =
"-----BEGIN PUBLIC KEY-----\n"
"MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAyK81eDgzzRup7lMvph9o\n"
"PsuEa6/EB3eacp8eWjIBTpZnSXHAPPINAsBwMleTbUap4Yfcls8gtIq2be5vXvce\n"
"zGbZj4mwnDaQbaE1eEMrM1ckmTjnFjBwW7Xsp8+sqWU3JJYi1G3YbF/QPT4esZfm\n"
"ZLI5FQ6lTJTNltH3rB5EfzrYAtVQe8jRZ3b3KDMNCQXeP9HCCMd4NJ0Tg6GG1tgw\n"
"XztFhC819IVKfbSGdXa9ivE+sbp1NVWge9c/sKbzpdATsBkx8c4QBT0a3DW6rb02\n"
"GBl4ghTK7EDpfHRcYLA/Omk+YksMKXtuq0mPvCLP0Z7co+LC6FQdtvCPRehf/uCu\n"
"AwIDAQAB\n"
"-----END PUBLIC KEY-----\n";

// =========================================================
// OTA METADATA
// =========================================================

typedef struct
{
    char version[16];

    int size;

    int chunk_size;

    int total_chunks;

    uint8_t sha256[32];

    char signature[512];

} ota_metadata_t;

// =========================================================
// WIFI
// =========================================================

void wifi_init()
{
    esp_err_t ret = nvs_flash_init();

    if (ret != ESP_OK)
    {
        nvs_flash_erase();
        nvs_flash_init();
    }

    esp_netif_init();

    esp_event_loop_create_default();

    esp_netif_create_default_wifi_sta();

    wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();

    esp_wifi_init(&cfg);

    wifi_config_t wifi_config = {
        .sta = {
            .ssid = WIFI_SSID,
            .password = WIFI_PASS
        }
    };

    esp_wifi_set_mode(WIFI_MODE_STA);

    esp_wifi_set_config(WIFI_IF_STA, &wifi_config);

    esp_wifi_start();

    esp_wifi_connect();

    ESP_LOGI(TAG, "WiFi connected");
}

// =========================================================
// UART
// =========================================================

void uart_init_stm32()
{
    uart_config_t config = {
        .baud_rate = 115200,
        .data_bits = UART_DATA_8_BITS,
        .parity    = UART_PARITY_DISABLE,
        .stop_bits = UART_STOP_BITS_1,
        .flow_ctrl = UART_HW_FLOWCTRL_DISABLE
    };

    uart_driver_install(
        UART_PORT,
        UART_BUF_SIZE,
        0,
        0,
        NULL,
        0
    );

    uart_param_config(UART_PORT, &config);

    uart_set_pin(
        UART_PORT,
        UART_TX_PIN,
        UART_RX_PIN,
        UART_PIN_NO_CHANGE,
        UART_PIN_NO_CHANGE
    );

    ESP_LOGI(TAG, "UART init done");
}

// =========================================================
// HEX STRING -> BYTES
// =========================================================

void hex_to_bytes(const char *hex, uint8_t *out)
{
    for (int i = 0; i < 32; i++)
    {
        sscanf(hex + i * 2, "%2hhx", &out[i]);
    }
}

// =========================================================
// HTTP READ ALL
// =========================================================

int http_read_all(
    esp_http_client_handle_t client,
    uint8_t *buffer,
    int max_len)
{
    int total = 0;
    int len;

    while ((len = esp_http_client_read(
                client,
                (char *)buffer + total,
                max_len - total - 1)) > 0)
    {
        total += len;
    }

    buffer[total] = '\0';

    return total;
}

// =========================================================
// GET METADATA
// =========================================================

int ota_get_metadata(ota_metadata_t *meta)
{
    uint8_t buffer[2048] = {0};

    esp_http_client_config_t config = {
        .url = SERVER_URL "/metadata",
        .method = HTTP_METHOD_GET,
        .timeout_ms = 5000,
    };

    esp_http_client_handle_t client =
        esp_http_client_init(&config);

    if (esp_http_client_open(client, 0) != ESP_OK)
    {
        ESP_LOGE(TAG, "Metadata open fail");
        return -1;
    }

    esp_http_client_fetch_headers(client);

    int len = http_read_all(
        client,
        buffer,
        sizeof(buffer)
    );

    esp_http_client_close(client);

    esp_http_client_cleanup(client);

    if (len <= 0)
    {
        ESP_LOGE(TAG, "Metadata empty");
        return -1;
    }

    cJSON *root = cJSON_Parse((char *)buffer);

    if (!root)
    {
        ESP_LOGE(TAG, "JSON parse fail");
        return -1;
    }

    strcpy(
        meta->version,
        cJSON_GetObjectItem(root, "version")->valuestring
    );

    meta->size =
        cJSON_GetObjectItem(root, "size")->valueint;

    meta->chunk_size =
        cJSON_GetObjectItem(root, "chunk_size")->valueint;

    meta->total_chunks =
        cJSON_GetObjectItem(root, "total_chunks")->valueint;

    strcpy(
        meta->signature,
        cJSON_GetObjectItem(root, "signature")->valuestring
    );

    hex_to_bytes(
        cJSON_GetObjectItem(root, "sha256")->valuestring,
        meta->sha256
    );

    cJSON_Delete(root);

    ESP_LOGI(TAG, "Metadata OK");

    return 0;
}

// =========================================================
// RSA VERIFY
// =========================================================

int ota_verify_signature(
    uint8_t hash[32],
    const char *signature_b64)
{
    int ret;

    mbedtls_pk_context pk;

    mbedtls_pk_init(&pk);

    ret = mbedtls_pk_parse_public_key(
        &pk,
        (const unsigned char *)PUBLIC_KEY_PEM,
        strlen(PUBLIC_KEY_PEM) + 1
    );

    if (ret != 0)
    {
        ESP_LOGE(TAG, "Public key parse fail");
        return -1;
    }

    uint8_t signature[256];

    size_t sig_len = 0;

    ret = mbedtls_base64_decode(
        signature,
        sizeof(signature),
        &sig_len,
        (const unsigned char *)signature_b64,
        strlen(signature_b64)
    );

    if (ret != 0)
    {
        ESP_LOGE(TAG, "Base64 decode fail");

        mbedtls_pk_free(&pk);

        return -1;
    }

    ret = mbedtls_pk_verify(
        &pk,
        MBEDTLS_MD_SHA256,
        hash,
        32,
        signature,
        sig_len
    );

    mbedtls_pk_free(&pk);

    if (ret == 0)
    {
        ESP_LOGI(TAG, "RSA VERIFY OK");
        return 0;
    }

    ESP_LOGE(TAG, "RSA VERIFY FAIL");

    return -1;
}

// =========================================================
// STM32 READY
// =========================================================

int stm32_wait_ready()
{
    uint8_t buf[64] = {0};

    int timeout = 0;

    while (timeout < 10000)
    {
        int len = uart_read_bytes(
            UART_PORT,
            buf,
            sizeof(buf) - 1,
            100 / portTICK_PERIOD_MS
        );

        if (len > 0)
        {
            buf[len] = 0;

            if (strcmp((char *)buf, "READY\n") == 0 ||
                strstr((char *)buf, "READY"))
            {
                ESP_LOGI(TAG, "STM32 READY");
                return 0;
            }
        }

        timeout += 100;
    }

    ESP_LOGE(TAG, "STM32 READY timeout");

    return -1;
}

// =========================================================
// WAIT ACK
// =========================================================

int wait_ack()
{
    uint8_t buf[32] = {0};

    uart_flush_input(UART_PORT);

    int len = uart_read_bytes(
        UART_PORT,
        buf,
        sizeof(buf) - 1,
        ACK_TIMEOUT_MS / portTICK_PERIOD_MS
    );

    if (len <= 0)
    {
        ESP_LOGE(TAG, "ACK timeout");
        return -1;
    }

    buf[len] = 0;

    if (strstr((char *)buf, "OK"))
    {
        return 0;
    }

    if (strstr((char *)buf, "ERR"))
    {
        return -1;
    }

    ESP_LOGE(TAG, "ACK unknown: %s", buf);

    return -1;
}

// =========================================================
// SEND ONE HEX LINE
// =========================================================

int send_hex_line(char *line)
{
    if (line[0] != ':')
        return 0;

    int retry = 0;

    while (retry < LINE_RETRY_MAX)
    {
        uart_write_bytes(
            UART_PORT,
            line,
            strlen(line)
        );

        uart_write_bytes(
            UART_PORT,
            "\n",
            1
        );

        ESP_LOGI(TAG, "SEND: %s", line);

        if (wait_ack() == 0)
        {
            ESP_LOGI(TAG, "ACK OK");
            return 0;
        }

        retry++;

        ESP_LOGW(
            TAG,
            "Resend (%d): %s",
            retry,
            line
        );
    }

    ESP_LOGE(TAG, "Line failed");

    return -1;
}

// =========================================================
// GET CHUNK
// =========================================================

int ota_get_chunk(
    int index,
    uint8_t *buffer)
{
    char url[128];

    sprintf(
        url,
        SERVER_URL "/firmware/%d",
        index
    );

    esp_http_client_config_t config = {
        .url = url,
        .method = HTTP_METHOD_GET,
        .timeout_ms = 5000,
    };

    esp_http_client_handle_t client =
        esp_http_client_init(&config);

    if (esp_http_client_open(client, 0) != ESP_OK)
    {
        ESP_LOGE(TAG, "Chunk open fail");

        esp_http_client_cleanup(client);

        return -1;
    }

    esp_http_client_fetch_headers(client);

    int total = 0;

    int len;

    while ((len = esp_http_client_read(
                client,
                (char *)buffer + total,
                CHUNK_SIZE - total)) > 0)
    {
        total += len;
    }

    esp_http_client_close(client);

    esp_http_client_cleanup(client);

    if (total <= 0)
    {
        ESP_LOGE(TAG, "Chunk empty");

        return -1;
    }

    return total;
}

// =========================================================
// STREAM CHUNK TO STM32
// =========================================================

int process_chunk_stream(
    uint8_t *chunk,
    int len)
{
    char line[MAX_LINE_SIZE];

    int idx = 0;

    for (int i = 0; i < len; i++)
    {
        char c = chunk[i];

        if (c == '\n')
        {
            line[idx] = '\0';

            if (idx > 0)
            {
                if (send_hex_line(line) != 0)
                {
                    return -1;
                }
            }

            idx = 0;
        }
        else if (c != '\r')
        {
            if (idx < sizeof(line) - 1)
            {
                line[idx++] = c;
            }
            else
            {
                ESP_LOGE(TAG, "HEX line overflow");

                return -1;
            }
        }
    }

    return 0;
}

// =========================================================
// COMMIT / ABORT
// =========================================================

int stm32_commit()
{
    uint8_t buf[64] = {0};

    uart_flush_input(UART_PORT);

    uart_write_bytes(
        UART_PORT,
        "COMMIT\n",
        7
    );

    int len = uart_read_bytes(
        UART_PORT,
        buf,
        sizeof(buf) - 1,
        3000 / portTICK_PERIOD_MS
    );

    if (len <= 0)
    {
        ESP_LOGE(TAG, "COMMIT timeout");
        return -1;
    }

    buf[len] = 0;

    if (strstr((char*)buf, "COMMIT_OK"))
    {
        ESP_LOGI(TAG, "COMMIT OK");
        return 0;
    }

    ESP_LOGE(TAG, "COMMIT FAIL");

    return -1;
}

void stm32_abort()
{
    uart_write_bytes(
        UART_PORT,
        "ABORT\n",
        6
    );

    ESP_LOGE(TAG, "ABORT sent");
}

// =========================================================
// OTA TASK
// =========================================================

void ota_task(void *pv)
{
    ota_metadata_t meta;

    uint8_t chunk[CHUNK_SIZE];

    uint8_t calc_hash[32];

    mbedtls_sha256_context sha_ctx;

    // =====================================================
    // GET METADATA
    // =====================================================

    if (ota_get_metadata(&meta) != 0)
    {
        goto FAIL;
    }

    // =====================================================
    // STM32 READY
    // =====================================================

    if (stm32_start_ota() != 0)
    {
        goto FAIL;
    }

    // =====================================================
    // SHA256 INIT
    // =====================================================

    mbedtls_sha256_init(&sha_ctx);

    mbedtls_sha256_starts(
        &sha_ctx,
        0
    );

    // =====================================================
    // DOWNLOAD + STREAM
    // =====================================================

    for (int i = 0; i < meta.total_chunks; i++)
    {
        int len = ota_get_chunk(
            i,
            chunk
        );

        if (len <= 0)
        {
            ESP_LOGE(
                TAG,
                "Chunk fail: %d",
                i
            );

            goto FAIL;
        }

        // SHA256 realtime
        mbedtls_sha256_update(
            &sha_ctx,
            chunk,
            len
        );

        // stream UART
        if (process_chunk_stream(
                chunk,
                len) != 0)
        {
            goto FAIL;
        }

        ESP_LOGI(
            TAG,
            "Chunk %d/%d streamed",
            i + 1,
            meta.total_chunks
        );
    }

    // =====================================================
    // FINAL HASH
    // =====================================================

    mbedtls_sha256_finish(
        &sha_ctx,
        calc_hash
    );

    ESP_LOG_BUFFER_HEX(
        "CALC HASH",
        calc_hash,
        32
    );

    ESP_LOG_BUFFER_HEX(
        "META HASH",
        meta.sha256,
        32
    );

    // =====================================================
    // HASH VERIFY
    // =====================================================

    if (memcmp(
            calc_hash,
            meta.sha256,
            32) != 0)
    {
        ESP_LOGE(TAG, "HASH FAIL");

        goto FAIL;
    }

    ESP_LOGI(TAG, "HASH OK");

    // =====================================================
    // RSA VERIFY
    // =====================================================

    if (ota_verify_signature(
            calc_hash,
            meta.signature) != 0)
    {
        ESP_LOGE(TAG, "RSA FAIL");

        goto FAIL;
    }

    ESP_LOGI(TAG, "RSA VERIFIED");

    // =====================================================
    // COMMIT
    // =====================================================

    if (stm32_set_version(meta.version) != 0)
    {
        ESP_LOGE(TAG, "SET VERSION FAIL");
        goto FAIL;
    }

    if (stm32_commit() != 0)
    {
        ESP_LOGE(TAG, "COMMIT FAIL");
        goto FAIL;
    }

    ESP_LOGI(TAG, "OTA SUCCESS");



    vTaskDelete(NULL);

FAIL:

    stm32_abort();

    ESP_LOGE(TAG, "OTA FAILED");

    vTaskDelete(NULL);
}

// =========================================================
// REGISTER DEVICE
// =========================================================

int register_device()
{
    char url[128];

    sprintf(
        url,
        SERVER_URL "/register"
    );

    uint8_t mac[6];

    esp_read_mac(mac, ESP_MAC_WIFI_STA);

    char json_body[512];

    sprintf(
        json_body,
        "{"
        "\"device_id\":\"%s\","
        "\"firmware_version\":\"%s\","
        "\"board\":\"ESP32_GATEWAY\","
        "\"mac\":\"%02X:%02X:%02X:%02X:%02X:%02X\""
        "}",
        DEVICE_ID,
        g_firmware_version,
        mac[0],
        mac[1],
        mac[2],
        mac[3],
        mac[4],
        mac[5]
    );

    esp_http_client_config_t config = {
        .url = url,
        .method = HTTP_METHOD_POST,
        .timeout_ms = 5000,
    };

    esp_http_client_handle_t client =
        esp_http_client_init(&config);

    esp_http_client_set_header(
        client,
        "Content-Type",
        "application/json"
    );

    esp_http_client_set_post_field(
        client,
        json_body,
        strlen(json_body)
    );

    esp_err_t err =
        esp_http_client_perform(client);

    if (err != ESP_OK)
    {
        ESP_LOGE(
            TAG,
            "Register failed"
        );

        esp_http_client_cleanup(client);

        return -1;
    }

    int status =
        esp_http_client_get_status_code(client);

    esp_http_client_cleanup(client);

    if (status == 200)
    {
        ESP_LOGI(
            TAG,
            "Device registered"
        );

        return 0;
    }

    ESP_LOGE(
        TAG,
        "Register HTTP error: %d",
        status
    );

    return -1;
}

// =========================================================
// HEARTBEAT
// =========================================================

int send_heartbeat()
{
    char url[128];

    sprintf(
        url,
        SERVER_URL "/heartbeat"
    );

    char json_body[256];

    sprintf(
        json_body,
        "{"
        "\"device_id\":\"%s\","
        "\"firmware_version\":\"%s\""
        "}",
        DEVICE_ID,
        g_firmware_version
    );

    esp_http_client_config_t config = {
        .url = url,
        .method = HTTP_METHOD_POST,
        .timeout_ms = 5000,
    };

    esp_http_client_handle_t client =
        esp_http_client_init(&config);

    esp_http_client_set_header(
        client,
        "Content-Type",
        "application/json"
    );

    esp_http_client_set_post_field(
        client,
        json_body,
        strlen(json_body)
    );

    esp_err_t err =
        esp_http_client_perform(client);

    if (err != ESP_OK)
    {
        ESP_LOGE(
            TAG,
            "Heartbeat failed"
        );

        esp_http_client_cleanup(client);

        return -1;
    }

    esp_http_client_cleanup(client);

    ESP_LOGI(
        TAG,
        "Heartbeat sent"
    );

    return 0;
}

// =========================================================
// HEARTBEAT TASK
// =========================================================

void heartbeat_task(void *pv)
{
    while (1)
    {
        send_heartbeat();

        vTaskDelay(
            10000 / portTICK_PERIOD_MS
        );
    }
}

// =========================================================
// CHECK UPDATE
// =========================================================

int check_update()
{
    char url[128];

    sprintf(
        url,
        SERVER_URL "/check_update"
    );

    char json_body[256];

    sprintf(
        json_body,
        "{"
        "\"device_id\":\"%s\","
        "\"firmware_version\":\"%s\""
        "}",
        DEVICE_ID,
        g_firmware_version
    );

    ESP_LOGI(
        TAG,
        "Check update request: %s",
        json_body
    );

    esp_http_client_config_t config = {
        .url = url,
        .method = HTTP_METHOD_POST,
        .timeout_ms = 10000,
    };

    esp_http_client_handle_t client =
        esp_http_client_init(&config);

    if (client == NULL)
    {
        ESP_LOGE(TAG, "HTTP client init fail");
        return 0;
    }

    esp_http_client_set_header(
        client,
        "Content-Type",
        "application/json"
    );

    // =====================================================
    // OPEN
    // =====================================================

    esp_err_t err =
        esp_http_client_open(
            client,
            strlen(json_body)
        );

    if (err != ESP_OK)
    {
        ESP_LOGE(
            TAG,
            "HTTP open fail: %s",
            esp_err_to_name(err)
        );

        esp_http_client_cleanup(client);

        return 0;
    }

    // =====================================================
    // WRITE BODY
    // =====================================================

    int wlen =
        esp_http_client_write(
            client,
            json_body,
            strlen(json_body)
        );

    if (wlen <= 0)
    {
        ESP_LOGE(TAG, "HTTP write fail");

        esp_http_client_close(client);
        esp_http_client_cleanup(client);

        return 0;
    }

    // =====================================================
    // FETCH HEADERS
    // =====================================================

    int content_length =
        esp_http_client_fetch_headers(client);

    ESP_LOGI(
        TAG,
        "Content length: %d",
        content_length
    );

    // =====================================================
    // READ RESPONSE
    // =====================================================

    char response[512] = {0};

    int len =
        esp_http_client_read_response(
            client,
            response,
            sizeof(response) - 1
        );

    esp_http_client_close(client);
    esp_http_client_cleanup(client);

    if (len <= 0)
    {
        ESP_LOGE(TAG, "Empty response");
        return 0;
    }

    response[len] = 0;

    ESP_LOGI(
        TAG,
        "Check update response: %s",
        response
    );

    // =====================================================
    // PARSE JSON
    // =====================================================

    cJSON *root = cJSON_Parse(response);

    if (!root)
    {
        ESP_LOGE(TAG, "JSON parse fail");
        return 0;
    }

    cJSON *update_item =
        cJSON_GetObjectItem(root, "update");

    cJSON *version_item =
        cJSON_GetObjectItem(root, "latest_version");

    if (!update_item || !version_item)
    {
        ESP_LOGE(TAG, "Invalid JSON");

        cJSON_Delete(root);

        return 0;
    }

    int update =
        update_item->valueint;

    char *latest_version =
        version_item->valuestring;

    ESP_LOGI(TAG, "Current : %s", g_firmware_version);
    ESP_LOGI(TAG, "Latest  : %s", latest_version);

    cJSON_Delete(root);

    return update;
}

// =========================================================
// Get version of firmware form STM32
// =========================================================
int stm32_get_version(char *version_out)
{
    uint8_t buf[64] = {0};

    uart_flush_input(UART_PORT);

    uart_write_bytes(
        UART_PORT,
        "GET_VERSION\n",
        12
    );

    int len = uart_read_bytes(
        UART_PORT,
        buf,
        sizeof(buf) - 1,
        2000 / portTICK_PERIOD_MS
    );

    if (len <= 0)
    {
        ESP_LOGE(TAG, "GET_VERSION timeout");
        return -1;
    }

    buf[len] = 0;

    ESP_LOGI(
        TAG,
        "STM32 RESPONSE: %s",
        buf
    );

    char *ptr =
        strstr((char *)buf, "VERSION:");

    if (!ptr)
    {
        ESP_LOGE(TAG, "Invalid VERSION response");
        return -1;
    }

    ptr += strlen("VERSION:");

    strncpy(
        version_out,
        ptr,
        15
    );

    version_out[15] = 0;

    // remove newline
    char *newline =
        strchr(version_out, '\n');

    if (newline)
    {
        *newline = 0;
    }

    return 0;
}

// =========================================================
// Trigger OTA
// =========================================================
int stm32_start_ota()
{
    uart_flush_input(UART_PORT);

    uart_write_bytes(
        UART_PORT,
        "START_OTA\n",
        10
    );

    return stm32_wait_ready();
}

int stm32_set_version(const char *version)
{
    char cmd[64];

    uint8_t buf[64] = {0};

    sprintf(
        cmd,
        "SET_VERSION:%s\n",
        version
    );

    uart_flush_input(UART_PORT);

    uart_write_bytes(
        UART_PORT,
        cmd,
        strlen(cmd)
    );

    int len = uart_read_bytes(
        UART_PORT,
        buf,
        sizeof(buf) - 1,
        2000 / portTICK_PERIOD_MS
    );

    if (len <= 0)
    {
        return -1;
    }

    buf[len] = 0;

    if (strstr((char*)buf, "VERSION_OK"))
    {
        return 0;
    }

    return -1;
}

// =========================================================
// MAIN
// =========================================================

void app_main()
{
    wifi_init();

    uart_init_stm32();

    vTaskDelay(
        5000 / portTICK_PERIOD_MS
    );

    if (stm32_get_version(
        g_firmware_version) != 0)
    {
        ESP_LOGE(TAG, "Cannot get STM32 version");

        strcpy(
            g_firmware_version,
            "0.0.0"
        );
    }

    ESP_LOGI(
        TAG,
        "STM32 FW VERSION: %s",
        g_firmware_version
    );

    register_device();

    if (check_update())
    {
        ESP_LOGI(TAG, "UPDATE AVAILABLE");
        xTaskCreate(
        ota_task,
        "ota_task",
        12288,
        NULL,
        5,
        NULL
    );
    }
    else
    {
        ESP_LOGI(TAG, "NO UPDATE");
    }

    xTaskCreate(
    heartbeat_task,
    "heartbeat_task",
    4096,
    NULL,
    3,
    NULL
    );
}