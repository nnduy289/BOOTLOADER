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
#include "freertos/semphr.h"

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


#include "nvs_flash.h"
#include "nvs.h"
#include "esp_log.h"

// =========================================================
// CONFIG
// =========================================================

#define WIFI_SSID      "Pham Huong"
#define WIFI_PASS      "manh1110@"

// #define WIFI_SSID      "dongdua861"
// #define WIFI_PASS      ""

// #define WIFI_SSID      "Zone Six 10NTP"
// #define WIFI_PASS      "10nguyentriphuong"

// #define WIFI_SSID      "iQOO Z9 Turbo"
// #define WIFI_PASS      "cuduycutehehe"

#define SERVER_URL     "http://192.168.1.5:5000"

#define UART_PORT      UART_NUM_1
#define UART_TX_PIN    17
#define UART_RX_PIN    16

#define UART_BUF_SIZE  1024

#define CHUNK_SIZE     512

#define ACK_TIMEOUT_MS 50
#define LINE_RETRY_MAX 3

#define MAX_LINE_SIZE  512

#define SLOT_A_ADDR        0x08004000
#define SLOT_B_ADDR        0x08010000
#define SLOT_C_ADDR        0x0801C000 

#define HEARTBEAT_PRIORITY     3
#define OTA_MONITOR_PRIORITY   8
#define OTA_PRIORITY          10

static const char *TAG = "SECURE_OTA";

#define DEVICE_ID "NODE_002"
char g_firmware_version[16] = "0.0.0";

volatile bool g_ota_running = false;
volatile bool g_allow_checkupdate = true;

/* =========================================================
 *                      OTA STATE
 * =========================================================
 */

typedef enum
{
    FW_STATE_VALID      = 0,
    FW_STATE_UPDATING   = 1,
    FW_STATE_PENDING    = 2,
    FW_STATE_ROLLBACK   = 3,
    FW_STATE_IDLE       = 4
} FirmwareState_t;

int stm32_start_ota();
int stm32_set_version(const char *version);

// =========================================================
// PUBLIC KEY
// =========================================================

static char *PUBLIC_KEY_PEM = NULL;

esp_err_t load_public_key_to_global(void) {
    nvs_handle_t my_handle;
    esp_err_t err;

    err = nvs_open("storage", NVS_READONLY, &my_handle);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "Khong the mo NVS namespace! Ma loi: %s", esp_err_to_name(err));
        return err;
    }

    size_t required_size = 0;
    err = nvs_get_str(my_handle, "pub_key", NULL, &required_size);
    
    if (err == ESP_OK) {
        PUBLIC_KEY_PEM = malloc(required_size);
        
        if (PUBLIC_KEY_PEM != NULL) {
            err = nvs_get_str(my_handle, "pub_key", PUBLIC_KEY_PEM, &required_size);
            if (err == ESP_OK) {
                ESP_LOGI(TAG, "Da tai Key vao bien toan cuc thanh cong (%d bytes)!", required_size);
            } else {
                ESP_LOGE(TAG, "Loi khi sao chep du lieu Key: %s", esp_err_to_name(err));
                // Phải free vùng nhớ đã malloc trước khi gán về NULL
                free(PUBLIC_KEY_PEM); 
                PUBLIC_KEY_PEM = NULL;
            }
        } else {
            ESP_LOGE(TAG, "Khong du bo nho RAM de cap phat %d bytes cho Key!", required_size);
            err = ESP_ERR_NO_MEM;
        }
    } else if (err == ESP_ERR_NVS_NOT_FOUND) {
        ESP_LOGW(TAG, "Khong tim thay khoa 'pub_key' trong NVS.");
    } else {
        ESP_LOGE(TAG, "Loi doc NVS: %s", esp_err_to_name(err));
    }

    nvs_close(my_handle);
    return err;
}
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

const char* slot_name(uint32_t addr)
{
    switch(addr)
    {
        case SLOT_A_ADDR:
            return "SLOT_A";

        case SLOT_B_ADDR:
            return "SLOT_B";
        case SLOT_C_ADDR:
            return "SLOT_C";
        default:
            return "UNKNOWN";
    }
}

const char* state_to_string(uint32_t state)
{
    switch(state)
    {
        case FW_STATE_VALID:
            return "VALID";

        case FW_STATE_UPDATING:
            return "UPDATING";

        case FW_STATE_PENDING:
            return "PENDING";

        case FW_STATE_ROLLBACK:
            return "ROLLBACK";

        case FW_STATE_IDLE:
            return "IDLE";
            
        default:
            return "UNKNOWN";
    }
}

// =========================================================
// STM32 METADATA
// =========================================================
typedef struct
{
    uint32_t active_addr;
    uint32_t rollback_addr;
    uint32_t ota_addr;

    uint32_t firmware_state;

    uint32_t boot_confirmed;

    uint32_t boot_fail_count;

    char slot_a_version[16];
    char slot_b_version[16];
    char slot_c_version[16];

} stm32_metadata_t;

stm32_metadata_t g_stm32_meta;
const char* get_active_version(const stm32_metadata_t *meta);
int stm32_get_metadata(stm32_metadata_t *meta);
int refresh_stm32_metadata(void);
int compare_version(
    const char *current,
    const char *latest);
int send_heartbeat(void);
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

    if(strstr((char *)buf, "Wrong OTA Address")){
        return -2;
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

        int8_t ack = wait_ack();

         if (ack == 0)
         {
             ESP_LOGI(TAG, "ACK OK");
             return 0;
         }
         else if(ack == -2)
         {
             ESP_LOGE(TAG, "STM32 Wrong OTA Address");
             return -1;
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
// COMMIT / ABORT / CONFIRM BOOT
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

int stm32_confirm_boot()
{
    uint8_t buf[64] = {0};

    uart_flush_input(UART_PORT);

    uart_write_bytes(
        UART_PORT,
        "CONFIRM_BOOT\n",
        12
    );

    int len = uart_read_bytes(
        UART_PORT,
        buf,
        sizeof(buf) - 1,
        3000 / portTICK_PERIOD_MS
    );

    if (len <= 0)
    {
        ESP_LOGE(TAG, "CONFIRM_BOOT timeout");
        return -1;
    }

    buf[len] = 0;

    if (strstr((char*)buf, "BOOT_CONFIRMED"))
    {
        ESP_LOGI(TAG, "BOOT_CONFIRMED OK");
        return 0;
    }

    ESP_LOGE(TAG, "CONFIRM_BOOT FAIL");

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

int stm32_wait_ready_commit()
{
    uint8_t buf[64] = {0};

    int timeout = 0;

    while (timeout < 5000)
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

            ESP_LOGI(
                TAG,
                "STM32: %s",
                (char*)buf
            );

            if (strstr(
                    (char*)buf,
                    "READY_COMMIT"))
            {
                ESP_LOGI(
                    TAG,
                    "STM32 READY COMMIT"
                );

                return 0;
            }
        }

        timeout += 100;
    }

    ESP_LOGE(
        TAG,
        "READY_COMMIT timeout"
    );

    return -1;
}

// =========================================================
// OTA TASK
// =========================================================

void ota_task(void *pv)
{

    ota_metadata_t meta;
    stm32_metadata_t stm_meta;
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
    // CHECK STATUS OF STM32
    // =====================================================
    // if (stm32_get_metadata(&stm_meta) != 0)
    // {
    //     goto FAIL;
    // }

    // if(stm_meta.firmware_state == 1)
    // {
    //     ESP_LOGE(TAG, "STM32 already has new firmware");
    // }else{
    //     goto FAIL;
    // }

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

    // if (stm32_wait_ready_commit() != 0)
    // {
    //     ESP_LOGE(TAG, "STM32 not ready for commit");
    //     goto FAIL;
    // }

    if (stm32_set_version(meta.version) != 0)
    {
        ESP_LOGE(TAG, "SET VERSION FAIL");
        goto FAIL;
    }

    //COMMIT xong, stm32 send lại 
    if (stm32_commit() != 0)
    {
        ESP_LOGE(TAG, "COMMIT FAIL");
        goto FAIL;
    }

    ESP_LOGI(TAG, "OTA SUCCESS");

    // if(stm32_confirm_boot() != 0)
    // {
    //     ESP_LOGE(TAG, "BOOT CONFIRM FAIL");
    //     goto FAIL;
    // }

    // update local firmware version
    stm32_get_metadata(&g_stm32_meta); //update firmware information from STM32
    
    strcpy(
            g_firmware_version,
            get_active_version(&g_stm32_meta)
        );
    
        if(g_stm32_meta.boot_confirmed == 0)
    {
            ESP_LOGE(TAG, "BOOT CONFIRM FAIL");
            ESP_LOGE(TAG, "Rolling back...");
         //wait for rollback if boot fail
         int retry = 0;
        while(retry < 5)
        {
            
            vTaskDelay(2000 / portTICK_PERIOD_MS);
            refresh_stm32_metadata();
            send_heartbeat(); //gửi heartbeat để cập nhật trạng thái rollback
            retry++;
            if(g_stm32_meta.boot_confirmed == 1)
            {
                g_allow_checkupdate = true;
                ESP_LOGI(TAG, "ROLLBACK OK");
                ESP_LOGI(TAG, "BOOT CONFIRM OK");
                ESP_LOGI(TAG, "Current active version: %s", get_active_version(&g_stm32_meta));
                break;
            }
            if(retry >= 5)
            {
                ESP_LOGE(TAG, "ROLLBACK FAIL");
                break;
            }
        }
    }
    g_ota_running = false;
    g_allow_checkupdate = true;

    vTaskDelete(NULL);

FAIL:

    stm32_abort();

    ESP_LOGE(TAG, "OTA FAILED");

    g_ota_running = false;
    g_allow_checkupdate = true;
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

    // sprintf(
    //     json_body,
    //     "{"
    //     "\"device_id\":\"%s\","
    //     "\"firmware_version\":\"%s\","
    //     "\"board\":\"ESP32_GATEWAY\","
    //     "\"mac\":\"%02X:%02X:%02X:%02X:%02X:%02X\""
    //     "}",
    //     DEVICE_ID,
    //     g_firmware_version,
    //     mac[0],
    //     mac[1],
    //     mac[2],
    //     mac[3],
    //     mac[4],
    //     mac[5]
    // );

    sprintf(
        json_body,
        "{"
        "\"device_id\":\"%s\","
        "\"firmware_version\":\"%s\","

        "\"active_addr\":\"0x%08lX\","
        "\"rollback_addr\":\"0x%08lX\","
        "\"ota_addr\":\"0x%08lX\","

        "\"active_slot\":\"%s\","
        "\"rollback_slot\":\"%s\","

        "\"board\":\"ESP32_GATEWAY\","
        "\"mac\":\"%02X:%02X:%02X:%02X:%02X:%02X\""
        "}",

        DEVICE_ID,
        g_firmware_version,

        g_stm32_meta.active_addr,
        g_stm32_meta.rollback_addr,
        g_stm32_meta.ota_addr,

        slot_name(g_stm32_meta.active_addr),
        slot_name(g_stm32_meta.rollback_addr),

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

    char json_body[1024];

    // sprintf(
    //     json_body,
    //     "{"
    //     "\"device_id\":\"%s\","
    //     "\"firmware_version\":\"%s\""
    //     "}",
    //     DEVICE_ID,
    //     g_firmware_version
    // );

    sprintf(
    json_body,
        "{"
        "\"device_id\":\"%s\","
        "\"firmware_version\":\"%s\","

        "\"active_addr\":\"0x%08lX\","
        "\"rollback_addr\":\"0x%08lX\","
        "\"ota_addr\":\"0x%08lX\","

        "\"active_slot\":\"%s\","
        "\"rollback_slot\":\"%s\","

        "\"slot_a_version\":\"%s\","
        "\"slot_b_version\":\"%s\","
        "\"slot_c_version\":\"%s\","

        "\"firmware_state\":%lu,"
        "\"firmware_state_text\":\"%s\","

        "\"boot_confirmed\":%lu,"
        "\"boot_fail_count\":%lu"

        "}",

        DEVICE_ID,
        g_firmware_version,

        g_stm32_meta.active_addr,
        g_stm32_meta.rollback_addr,
        g_stm32_meta.ota_addr,

        slot_name(g_stm32_meta.active_addr),
        slot_name(g_stm32_meta.rollback_addr),

        g_stm32_meta.slot_a_version,
        g_stm32_meta.slot_b_version,
        g_stm32_meta.slot_c_version,

        g_stm32_meta.firmware_state,
        state_to_string(
            g_stm32_meta.firmware_state
        ),

        g_stm32_meta.boot_confirmed,
        g_stm32_meta.boot_fail_count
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
    while(1)
    {
        if(!g_ota_running)
        {
            refresh_stm32_metadata();
        }
        send_heartbeat();
        vTaskDelay(
            pdMS_TO_TICKS(10000)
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

    int server_update =
    update_item->valueint;

    char *latest_version =
        version_item->valuestring;

    ESP_LOGI(TAG, "Current : %s", g_firmware_version);
    ESP_LOGI(TAG, "Latest  : %s", latest_version);

    // semantic version compare
    int newer =
        compare_version(
            g_firmware_version,
            latest_version
        );

    if (server_update && newer)
    {
        ESP_LOGI(TAG, "VALID UPDATE");

        cJSON_Delete(root);

        return 1;
    }

    ESP_LOGI(TAG, "NO NEW VERSION");

    cJSON_Delete(root);

    return 0;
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
        10000 / portTICK_PERIOD_MS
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
// Get metadata of STM32
// =========================================================
int stm32_get_metadata(stm32_metadata_t *meta)
{
    uint8_t buf[128] = {0};

    uart_flush_input(UART_PORT);

    uart_write_bytes(
        UART_PORT,
        "GET_METADATA\n",
        strlen("GET_METADATA\n")
    );

    int len = uart_read_bytes(
        UART_PORT,
        buf,
        sizeof(buf) - 1,
        10000 / portTICK_PERIOD_MS
    );

    if (len <= 0)
    {
        ESP_LOGE(TAG, "GET_METADATA timeout");

        return -1;
    }

    buf[len] = 0;

    ESP_LOGI(
        TAG,
        "STM32 META: %s",
        buf
    );

    char *ptr = strstr((char*)buf, "META:");

    if (!ptr)
    {
        ESP_LOGE(TAG, "Invalid META response");

        return -1;
    }

    ptr += strlen("META:");

    unsigned long active;
    unsigned long rollback;
    unsigned long ota_addr;

    char version[16];

    unsigned int state;
    unsigned int confirmed;
    unsigned int fail_count;

    char slot_a_version[16];
    char slot_b_version[16];
    char slot_c_version[16];

    int ret = sscanf(
        ptr,
        "%8lx,%8lx,%8lx,%u,%u,%u,%15[^,],%15[^,],%15s",

        &active,
        &rollback,
        &ota_addr,

        &state,
        &confirmed,
        &fail_count,

        slot_a_version,
        slot_b_version,
        slot_c_version
    );
    ESP_LOGI(TAG, "ret=%d", ret);
    if (ret != 9)
    {
        ESP_LOGE(TAG, "META parse fail");

        return -1;
    }

    meta->active_addr = (uint32_t)active;
    meta->rollback_addr = (uint32_t)rollback;
    meta->ota_addr = (uint32_t)ota_addr;
    meta->firmware_state  = state;
    meta->boot_confirmed  = confirmed;
    meta->boot_fail_count = fail_count;
    strcpy(
        meta->slot_a_version,
        slot_a_version
    );
    strcpy(
        meta->slot_b_version,
        slot_b_version
    );
    strcpy(
        meta->slot_c_version,
        slot_c_version
    );

    return 0;
}

int refresh_stm32_metadata(void)
{
    stm32_metadata_t temp;

    if(stm32_get_metadata(&temp) != 0)
    {
        ESP_LOGE(TAG, "Refresh metadata fail");
        return -1;
    }

    memcpy(
        &g_stm32_meta,
        &temp,
        sizeof(temp)
    );

    strcpy(
        g_firmware_version,
        get_active_version(&g_stm32_meta)
    );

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
        strlen("START_OTA\n")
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
        10000 / portTICK_PERIOD_MS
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

void ota_monitor_task(void *pv)
{
    while (1)
    {
       
        // tránh chạy nhiều OTA cùng lúc
        if (!g_ota_running)
        {
            ESP_LOGI(
                TAG,
                "Checking update..."
            );

        if(g_allow_checkupdate){
            if (check_update())
            {
                ESP_LOGI(
                    TAG,
                    "UPDATE AVAILABLE"
                );

                g_ota_running = true;
                g_allow_checkupdate = false;
                g_stm32_meta.firmware_state = 1; //đang có firmware mới, updating...
                send_heartbeat(); //gửi heartbeat ngay sau khi có update để server cập nhật trạng thái mới
                xTaskCreate(
                    ota_task,
                    "ota_task",
                    12288,
                    NULL,
                    OTA_PRIORITY,
                    NULL
                );
            }
            else
            {
                ESP_LOGI(
                    TAG,
                    "NO UPDATE"
                );
            }
        }
            
        }
        // check mỗi 10 giây
       
        vTaskDelay(
            pdMS_TO_TICKS(10000)
        );
    }
}

int compare_version(
    const char *current,
    const char *latest)
{
    int cur_major, cur_minor, cur_patch;

    int lat_major, lat_minor, lat_patch;

    sscanf(
        current,
        "%d.%d.%d",
        &cur_major,
        &cur_minor,
        &cur_patch
    );

    sscanf(
        latest,
        "%d.%d.%d",
        &lat_major,
        &lat_minor,
        &lat_patch
    );

    // compare MAJOR
    if (lat_major > cur_major)
        return 1;

    if (lat_major < cur_major)
        return 0;

    // compare MINOR
    if (lat_minor > cur_minor)
        return 1;

    if (lat_minor < cur_minor)
        return 0;

    // compare PATCH
    if (lat_patch > cur_patch)
        return 1;

    return 0;
}

const char* get_active_version(
    const stm32_metadata_t *meta)
{
    switch(meta->active_addr)
    {
        case SLOT_A_ADDR:
            return meta->slot_a_version;

        case SLOT_B_ADDR:
            return meta->slot_b_version;

        case SLOT_C_ADDR:
            return meta->slot_c_version;

        default:
            return "0.0.0";
    }
}


// =========================================================
// MAIN
// =========================================================

void app_main()
{
    esp_err_t err = nvs_flash_init();
    if (err == ESP_ERR_NVS_NO_FREE_PAGES || err == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        ESP_ERROR_CHECK(nvs_flash_erase());
        err = nvs_flash_init();
    }
    ESP_ERROR_CHECK(err);    

    wifi_init();

    uart_init_stm32();

    load_public_key_to_global();
    

    vTaskDelay(
        5000 / portTICK_PERIOD_MS
    );

    stm32_metadata_t stm32_meta;

    if (stm32_get_metadata(&stm32_meta) == 0)
    {
        memcpy(
            &g_stm32_meta,
            &stm32_meta,
            sizeof(stm32_metadata_t)
        );
    }
    else
    {
        memset(
            &g_stm32_meta,
            0,
            sizeof(g_stm32_meta)
        );
    }
     ESP_LOGI(
            TAG,
            "ACTIVE ADDR   : 0x%08lX",
            stm32_meta.active_addr
            );

        ESP_LOGI(
            TAG,
            "ROLLBACK ADDR : 0x%08lX",
            stm32_meta.rollback_addr
            );
            ESP_LOGI(
                TAG,
                "OTA ADDR      : 0x%08lX",
                stm32_meta.ota_addr
            );
        ESP_LOGI(
            TAG,
            "SLOT A VERSION: %s",
            stm32_meta.slot_a_version
        );
        ESP_LOGI(
            TAG,
            "SLOT B VERSION: %s",
            stm32_meta.slot_b_version
        );
        ESP_LOGI(
            TAG,
            "SLOT C VERSION: %s",
            stm32_meta.slot_c_version
        );

        strcpy(
            g_firmware_version,
            get_active_version(&stm32_meta)
        );
    register_device();

    xTaskCreate(
    ota_monitor_task,
    "ota_monitor_task",
    6144,
    NULL,
    OTA_MONITOR_PRIORITY,
    NULL
);

    xTaskCreate(
    heartbeat_task,
    "heartbeat_task",
    4096,
    NULL,
    HEARTBEAT_PRIORITY,
    NULL
    );
}