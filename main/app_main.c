/*
 * ESP TEE Attestation + Blinking LED Demo
 *
 * The device blinks an LED while running a TCP server. When a client
 * connects it may optionally send a 4-byte nonce (big-endian uint32);
 * if no bytes arrive the device uses a fixed default nonce. The TEE
 * then produces a signed JSON Entity Attestation Token containing the
 * nonce, firmware digests, and the attestation public key.
 *
 * Protocol:
 *   Client sends (optional): [4B nonce, big-endian]
 *   Device replies:          [4B token_len, big-endian][token_len bytes of JSON]
 *
 * SPDX-FileCopyrightText: 2026 Espressif Systems (Shanghai) CO LTD
 * SPDX-License-Identifier: Unlicense OR CC0-1.0
 */
#include <string.h>
#include <errno.h>
#include <stdatomic.h>

#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

#include "esp_system.h"
#include "esp_wifi.h"
#include "esp_event.h"
#include "esp_log.h"
#include "esp_netif.h"
#include "nvs_flash.h"
#include "driver/gpio.h"

#include "lwip/err.h"
#include "lwip/sockets.h"
#include "lwip/sys.h"
#include <lwip/netdb.h>

#include "esp_tee_attestation.h"
#include "esp_tee_sec_storage.h"
#include "mbedtls/sha256.h"

#include "sdkconfig.h"

/* -------------------------------------------------------------------------- */
/*  Configuration                                                              */
/* -------------------------------------------------------------------------- */
#define LED_GPIO          CONFIG_EXAMPLE_LED_GPIO
#define BLINK_PERIOD_MS   CONFIG_EXAMPLE_BLINK_PERIOD_MS
#define TCP_PORT          CONFIG_EXAMPLE_TCP_PORT
#define WIFI_SSID         CONFIG_EXAMPLE_WIFI_SSID
#define WIFI_PASS         CONFIG_EXAMPLE_WIFI_PASSWORD
#define WIFI_MAX_RETRY    CONFIG_EXAMPLE_WIFI_MAXIMUM_RETRY

#define ATT_TOKEN_BUF_SIZE  (1792)
#define ATT_DEFAULT_NONCE   (0xA1B2C3D4)
#define ATT_CLIENT_ID       (0x0FACADE0)
#define ATT_PSA_CERT_REF    ("0716053550477-10100")

/* Protocol commands */
#define CMD_GET_TOKEN   0x00  /* [optional 4B nonce] -> [4B len][token JSON] */
#define CMD_GET_STATUS  0x01  /* -> [1B led_state]; client sends [1B ack]    */

static const char *TAG = "tee_attest_blink";

/* -------------------------------------------------------------------------- */
/*  LED state — written by blink task, read by TCP task                        */
/* -------------------------------------------------------------------------- */
static atomic_int s_led_state = 0;

/* -------------------------------------------------------------------------- */
/*  WiFi                                                                       */
/* -------------------------------------------------------------------------- */
static EventGroupHandle_t s_wifi_event_group;
#define WIFI_CONNECTED_BIT BIT0
#define WIFI_FAIL_BIT      BIT1

static int s_retry_num = 0;

static void wifi_event_handler(void *arg, esp_event_base_t event_base,
                               int32_t event_id, void *event_data)
{
    if (event_base == WIFI_EVENT && event_id == WIFI_EVENT_STA_START) {
        esp_wifi_connect();
    } else if (event_base == WIFI_EVENT && event_id == WIFI_EVENT_STA_DISCONNECTED) {
        if (s_retry_num < WIFI_MAX_RETRY) {
            esp_wifi_connect();
            s_retry_num++;
            ESP_LOGI(TAG, "Retrying WiFi connection (%d/%d)", s_retry_num, WIFI_MAX_RETRY);
        } else {
            xEventGroupSetBits(s_wifi_event_group, WIFI_FAIL_BIT);
        }
    } else if (event_base == IP_EVENT && event_id == IP_EVENT_STA_GOT_IP) {
        ip_event_got_ip_t *event = (ip_event_got_ip_t *)event_data;
        ESP_LOGI(TAG, "Got IP: " IPSTR, IP2STR(&event->ip_info.ip));
        s_retry_num = 0;
        xEventGroupSetBits(s_wifi_event_group, WIFI_CONNECTED_BIT);
    }
}

static void wifi_init_sta(void)
{
    s_wifi_event_group = xEventGroupCreate();

    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());
    esp_netif_create_default_wifi_sta();

    wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
    ESP_ERROR_CHECK(esp_wifi_init(&cfg));

    esp_event_handler_instance_t instance_any_id;
    esp_event_handler_instance_t instance_got_ip;
    ESP_ERROR_CHECK(esp_event_handler_instance_register(WIFI_EVENT, ESP_EVENT_ANY_ID,
                                                        &wifi_event_handler, NULL, &instance_any_id));
    ESP_ERROR_CHECK(esp_event_handler_instance_register(IP_EVENT, IP_EVENT_STA_GOT_IP,
                                                        &wifi_event_handler, NULL, &instance_got_ip));

    wifi_config_t wifi_config = {
        .sta = {
            .ssid = WIFI_SSID,
            .password = WIFI_PASS,
            .threshold.authmode = WIFI_AUTH_WPA2_PSK,
        },
    };
    ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_STA));
    ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_STA, &wifi_config));
    ESP_ERROR_CHECK(esp_wifi_start());

    ESP_LOGI(TAG, "Connecting to WiFi SSID: %s ...", WIFI_SSID);

    EventBits_t bits = xEventGroupWaitBits(s_wifi_event_group,
                                           WIFI_CONNECTED_BIT | WIFI_FAIL_BIT,
                                           pdFALSE, pdFALSE, portMAX_DELAY);
    if (bits & WIFI_CONNECTED_BIT) {
        ESP_LOGI(TAG, "Connected to WiFi");
    } else {
        ESP_LOGE(TAG, "Failed to connect to WiFi");
    }
}

/* -------------------------------------------------------------------------- */
/*  LED blink task                                                             */
/* -------------------------------------------------------------------------- */
static void led_blink_task(void *pvParameters)
{
    gpio_reset_pin(LED_GPIO);
    gpio_set_direction(LED_GPIO, GPIO_MODE_INPUT_OUTPUT);

    while (1) {
        int state = atomic_load(&s_led_state);
        state = !state;
        atomic_store(&s_led_state, state);
        gpio_set_level(LED_GPIO, state);
        ESP_LOGI(TAG, "LED toggled -> %s", state ? "ON" : "OFF");
        vTaskDelay(pdMS_TO_TICKS(BLINK_PERIOD_MS));
    }
}

/* -------------------------------------------------------------------------- */
/*  Handle a single TCP client connection                                      */
/* -------------------------------------------------------------------------- */
static void handle_client(int sock)
{
    uint8_t cmd;
    if (recv(sock, &cmd, sizeof(cmd), 0) <= 0) {
        ESP_LOGW(TAG, "No command received");
        return;
    }

    if (cmd == CMD_GET_TOKEN) {
        /* Optionally receive a 4-byte nonce from the client */
        uint32_t nonce = ATT_DEFAULT_NONCE;
        uint8_t nonce_buf[4];
        int received = recv(sock, nonce_buf, sizeof(nonce_buf), MSG_DONTWAIT);
        if (received == 4) {
            nonce = ((uint32_t)nonce_buf[0] << 24) |
                    ((uint32_t)nonce_buf[1] << 16) |
                    ((uint32_t)nonce_buf[2] <<  8) |
                    ((uint32_t)nonce_buf[3] <<  0);
            ESP_LOGI(TAG, "Using client-provided nonce: 0x%08lx", (unsigned long)nonce);
        } else {
            ESP_LOGI(TAG, "Using default nonce: 0x%08lx", (unsigned long)nonce);
        }

        uint8_t *token_buf = calloc(ATT_TOKEN_BUF_SIZE, 1);
        if (token_buf == NULL) {
            ESP_LOGE(TAG, "Out of memory allocating token buffer");
            send(sock, "ERROR: oom\n", 11, 0);
            return;
        }

        uint32_t token_len = 0;
        esp_err_t err = esp_tee_att_generate_token(nonce, ATT_CLIENT_ID, ATT_PSA_CERT_REF,
                                                   token_buf, ATT_TOKEN_BUF_SIZE, &token_len);
        if (err != ESP_OK) {
            ESP_LOGE(TAG, "Failed to generate attestation token: 0x%x", err);
            send(sock, "ERROR: token gen\n", 17, 0);
            free(token_buf);
            return;
        }

        ESP_LOGI(TAG, "Attestation token generated, length: %lu (LED=%s)",
                 (unsigned long)token_len, atomic_load(&s_led_state) ? "ON" : "OFF");

        uint8_t len_hdr[4] = {
            (uint8_t)(token_len >> 24),
            (uint8_t)(token_len >> 16),
            (uint8_t)(token_len >>  8),
            (uint8_t)(token_len >>  0),
        };
        send(sock, len_hdr, sizeof(len_hdr), 0);
        send(sock, token_buf, token_len, 0);
        free(token_buf);

    } else if (cmd == CMD_GET_STATUS) {
        uint8_t status = (uint8_t)atomic_load(&s_led_state);

        /* SHA-256 hash the status byte, then sign with the TEE attestation key */
        uint8_t hash[32];
        mbedtls_sha256(&status, 1, hash, 0);

        esp_tee_sec_storage_key_cfg_t key_cfg = {
            .id   = CONFIG_SECURE_TEE_ATT_KEY_STR_ID,
            .type = ESP_SEC_STG_KEY_ECDSA_SECP256R1,
        };
        esp_tee_sec_storage_ecdsa_sign_t sig = {};
        esp_err_t err = esp_tee_sec_storage_ecdsa_sign(&key_cfg, hash, sizeof(hash), &sig);
        if (err != ESP_OK) {
            ESP_LOGE(TAG, "Failed to sign LED status: 0x%x", err);
            send(sock, "ERROR: sign\n", 12, 0);
            return;
        }

        /* Send [1B status][32B r][32B s] */
        send(sock, &status, 1, 0);
        send(sock, sig.sign_r, 32, 0);
        send(sock, sig.sign_s, 32, 0);
        ESP_LOGI(TAG, "Sent signed LED status: %s", status ? "ON" : "OFF");

        uint8_t ack;
        if (recv(sock, &ack, sizeof(ack), 0) == 1) {
            ESP_LOGI(TAG, "Server acknowledged with: 0x%02x", ack);
        }

    } else {
        ESP_LOGW(TAG, "Unknown command: 0x%02x", cmd);
        send(sock, "ERROR: unknown command\n", 22, 0);
    }
}

/* -------------------------------------------------------------------------- */
/*  TCP server task                                                            */
/* -------------------------------------------------------------------------- */
static void tcp_server_task(void *pvParameters)
{
    char addr_str[INET_ADDRSTRLEN];

    struct sockaddr_in dest_addr = {
        .sin_addr.s_addr = htonl(INADDR_ANY),
        .sin_family      = AF_INET,
        .sin_port        = htons(TCP_PORT),
    };

    int listen_sock = socket(AF_INET, SOCK_STREAM, IPPROTO_IP);
    if (listen_sock < 0) {
        ESP_LOGE(TAG, "Unable to create socket: errno %d", errno);
        vTaskDelete(NULL);
        return;
    }

    int opt = 1;
    setsockopt(listen_sock, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    if (bind(listen_sock, (struct sockaddr *)&dest_addr, sizeof(dest_addr)) != 0) {
        ESP_LOGE(TAG, "Socket unable to bind: errno %d", errno);
        close(listen_sock);
        vTaskDelete(NULL);
        return;
    }

    if (listen(listen_sock, 1) != 0) {
        ESP_LOGE(TAG, "Error during listen: errno %d", errno);
        close(listen_sock);
        vTaskDelete(NULL);
        return;
    }

    ESP_LOGI(TAG, "TCP server listening on port %d", TCP_PORT);

    while (1) {
        struct sockaddr_in source_addr;
        socklen_t addr_len = sizeof(source_addr);
        int sock = accept(listen_sock, (struct sockaddr *)&source_addr, &addr_len);
        if (sock < 0) {
            ESP_LOGE(TAG, "Unable to accept connection: errno %d", errno);
            break;
        }

        inet_ntoa_r(source_addr.sin_addr, addr_str, sizeof(addr_str));
        ESP_LOGI(TAG, "Connection from %s", addr_str);

        handle_client(sock);

        shutdown(sock, 0);
        close(sock);
    }

    close(listen_sock);
    vTaskDelete(NULL);
}

/* -------------------------------------------------------------------------- */
/*  app_main                                                                   */
/* -------------------------------------------------------------------------- */
void app_main(void)
{
    ESP_LOGI(TAG, "=== ESP TEE Attestation + Blink Demo ===");

    /* NVS is needed for WiFi */
    esp_err_t ret = nvs_flash_init();
    if (ret == ESP_ERR_NVS_NO_FREE_PAGES || ret == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        ESP_ERROR_CHECK(nvs_flash_erase());
        ret = nvs_flash_init();
    }
    ESP_ERROR_CHECK(ret);

    /* Start LED blink task immediately — independent of WiFi */
    xTaskCreate(led_blink_task, "led_blink", 2048, NULL, 5, NULL);

    /* Connect to WiFi (blocks until connected or retries exhausted) */
    wifi_init_sta();

    /* Start TCP server task — needs a larger stack for the token buffer */
    xTaskCreate(tcp_server_task, "tcp_server", 8192, NULL, 5, NULL);
}
