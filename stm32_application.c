#include "stm32f10x.h"
#include <stdint.h>
#include <string.h>

/* =========================================================
 *                    FLASH LAYOUT
 * =========================================================
 *
 * 0x08000000 ---------------- Bootloader
 * 0x08003C00 ---------------- Metadata (1KB)
 * 0x08004000 ---------------- Slot A
 * 0x08010000 ---------------- Slot B
 * 0x08020000 ---------------- Flash End
 *
 * =========================================================
 */

/* =========================================================
 *                      CONFIG
 * =========================================================
 */

#define METADATA_ADDR      0x08003C00

#define SLOT_A_ADDR        0x08004000
#define SLOT_B_ADDR        0x08010000
#define SLOT_C_ADDR        0x0801C000

#define FLASH_END_ADDR     0x08020000

#define FLASH_PAGE_SIZE    1024

#define RX_BUF_SIZE        1024

#define METADATA_MAGIC     0xDEADBEEF

#define OTA_BUTTON_PORT GPIOA
#define OTA_BUTTON_PIN  0

char pending_version[16] = {0};

uint32_t g_ota_target_slot = 0;

volatile uint32_t g_ms_ticks = 0;
void SysTick_Handler(void)
{
    g_ms_ticks++;
}
uint32_t millis(void)
{
    return g_ms_ticks;
}

/* =========================================================
 *                      OTA STATE
 * =========================================================
 */

#define OTA_STATE_IDLE        0xFFFFFFFF
#define OTA_STATE_UPDATING    0xAAAA5555
#define OTA_STATE_PENDING     0x12345678
#define OTA_STATE_VALID       0xA5A5A5A5
#define OTA_STATE_ROLLBACK    0xDEADBEEF

#define BOOT_FLAG_NORMAL        0x11111111
#define BOOT_FLAG_OTA_REQUEST   0x22222222
#define BOOT_FLAG_PENDING_APP   0x33333333
#define BOOT_FLAG_ROLLBACK      0x44444444
/* =========================================================
 *                    METADATA STRUCT
 * =========================================================
 */

typedef struct
{
    uint32_t magic;

    uint32_t active_addr;
    uint32_t rollback_addr;
    uint32_t ota_addr;

    uint32_t slotA_addr;
    uint32_t slotB_addr;
    uint32_t slotC_addr;

    uint32_t ota_state;

    uint32_t boot_flag;

    char firmware_version[16];

    uint32_t crc;

} Boot_Metadata_t;

/* =========================================================
 *                    UART BUFFER
 * =========================================================
 */

volatile uint8_t rx_buf[RX_BUF_SIZE];
volatile uint16_t rx_head = 0;
volatile uint16_t rx_tail = 0;

/* =========================================================
 *                    HEX STRUCT
 * =========================================================
 */

typedef struct
{
    uint8_t  length;
    uint16_t address;
    uint8_t  type;
    uint8_t  data[256];

} HexRecord_t;

/* =========================================================
 *                  FORWARD DECLARE
 * =========================================================
 */

void Metadata_Read(Boot_Metadata_t *meta);
void Metadata_Write(Boot_Metadata_t *meta);
void Metadata_Init_Default(void);


int Firmware_Is_Valid(uint32_t addr);
void delay_ms(uint32_t ms);
void OTA_Button_Init(void);
int OTA_Button_Pressed(void);

/* =========================================================
 *                    SIMPLE CRC
 * =========================================================
 */

uint32_t Calc_Metadata_CRC(Boot_Metadata_t *meta)
{
    uint32_t crc = 0;

    crc ^= meta->magic;
    crc ^= meta->active_addr;
    crc ^= meta->rollback_addr;
    crc ^= meta->ota_addr;
    crc ^= meta->slotA_addr;
    crc ^= meta->slotB_addr;
    crc ^= meta->slotC_addr;
    crc ^= meta->ota_state;
    crc ^= meta->boot_flag;

    return crc;
}

/* =========================================================
 *                    FLASH
 * =========================================================
 */

void Flash_Unlock(void)
{
    if (FLASH->CR & FLASH_CR_LOCK)
    {
        FLASH->KEYR = 0x45670123;
        FLASH->KEYR = 0xCDEF89AB;
    }
}

void Flash_Lock(void)
{
    FLASH->CR |= FLASH_CR_LOCK;
}

void Flash_Erase_Page(uint32_t addr)
{
    FLASH->CR |= FLASH_CR_PER;

    FLASH->AR = addr;

    FLASH->CR |= FLASH_CR_STRT;

    while (FLASH->SR & FLASH_SR_BSY);

    FLASH->CR &= ~FLASH_CR_PER;
}

void Flash_Write_HalfWord(uint32_t addr, uint16_t data)
{
    FLASH->CR |= FLASH_CR_PG;

    *(volatile uint16_t*)addr = data;

    while (FLASH->SR & FLASH_SR_BSY);

    FLASH->CR &= ~FLASH_CR_PG;
}

void Flash_Write(uint32_t addr, uint8_t *data, uint16_t len)
{
    Flash_Unlock();

    for (uint16_t i = 0; i < len; i += 2)
    {
        uint16_t halfword;

        if (i + 1 < len)
        {
            halfword = data[i] | (data[i + 1] << 8);
        }
        else
        {
            halfword = data[i] | (0xFF << 8);
        }

        Flash_Write_HalfWord(addr, halfword);

        addr += 2;
    }

    Flash_Lock();
}

void Flash_Erase_Slot(uint32_t slot_addr)
{
    uint32_t end_addr;

    Flash_Unlock();

    if (slot_addr == SLOT_A_ADDR)
    {
        end_addr = SLOT_B_ADDR;
    }
    else if (slot_addr == SLOT_B_ADDR)
    {
        end_addr = SLOT_C_ADDR;
    }
    else if (slot_addr == SLOT_C_ADDR)
    {
        end_addr = FLASH_END_ADDR;
    }
    else
    {
        Flash_Lock();
        return;
    }

    for (uint32_t addr = slot_addr;
         addr < end_addr;
         addr += FLASH_PAGE_SIZE)
    {
        Flash_Erase_Page(addr);
    }

    Flash_Lock();
}

/* =========================================================
 *                    METADATA
 * =========================================================
 */

void Metadata_Read(Boot_Metadata_t *meta)
{
    memcpy(meta, (void*)METADATA_ADDR, sizeof(Boot_Metadata_t));
}

void Metadata_Write(Boot_Metadata_t *meta)
{
    Flash_Unlock();

    Flash_Erase_Page(METADATA_ADDR);

    uint8_t *ptr = (uint8_t*)meta;

    for (uint32_t i = 0; i < sizeof(Boot_Metadata_t); i += 2)
    {
        uint16_t halfword;

        halfword = ptr[i] | (ptr[i + 1] << 8);

        Flash_Write_HalfWord(METADATA_ADDR + i, halfword);
    }

    Flash_Lock();
}

void Metadata_Init_Default(void)
{
    Boot_Metadata_t meta;

    meta.magic = METADATA_MAGIC;

    meta.active_addr   = SLOT_A_ADDR;
    meta.rollback_addr = SLOT_B_ADDR;
    meta.ota_addr      = SLOT_C_ADDR;
    
    meta.slotA_addr = SLOT_A_ADDR;
    meta.slotB_addr = SLOT_B_ADDR;
    meta.slotC_addr = SLOT_C_ADDR;

    meta.ota_state = OTA_STATE_VALID;
    meta.boot_flag = BOOT_FLAG_NORMAL;

    meta.crc = Calc_Metadata_CRC(&meta);
    strcpy(
    meta.firmware_version,
    "0.0.1"
    );
    Metadata_Write(&meta);
}

/* =========================================================
 *                    ROLLBACK
 * =========================================================
 */

void Rollback(Boot_Metadata_t *meta)
{
    meta->active_addr = meta->rollback_addr;

    meta->ota_state = OTA_STATE_VALID;

    meta->crc = Calc_Metadata_CRC(meta);

    Metadata_Write(meta);
}

/* =========================================================
 *                  SLOT MANAGEMENT
 * =========================================================
 */

uint32_t Get_Inactive_Slot(Boot_Metadata_t *meta)
{
    if (meta->active_addr == SLOT_A_ADDR)
    {
        return SLOT_B_ADDR;
    }

    return SLOT_A_ADDR;
}

/* =========================================================
 *                  UART
 * =========================================================
 */

void UART1_Init(void)
{
    RCC->APB2ENR |= RCC_APB2ENR_USART1EN;
    RCC->APB2ENR |= RCC_APB2ENR_IOPAEN;

    GPIOA->CRH &= ~(0xF << 4);
    GPIOA->CRH |=  (0xB << 4);

    GPIOA->CRH &= ~(0xF << 8);
    GPIOA->CRH |=  (0x4 << 8);

    USART1->BRR = 72000000 / 115200;

    USART1->CR1 |= USART_CR1_RXNEIE;

    USART1->CR1 |= USART_CR1_RE;
    USART1->CR1 |= USART_CR1_TE;

    USART1->CR1 |= USART_CR1_UE;

    NVIC_EnableIRQ(USART1_IRQn);
}

void USART1_IRQHandler(void)
{
    if (USART1->SR & USART_SR_RXNE)
    {
        uint8_t data = USART1->DR;

        uint16_t next = (rx_head + 1) % RX_BUF_SIZE;

        if (next != rx_tail)
        {
            rx_buf[rx_head] = data;

            rx_head = next;
        }
    }
}

int UART_ReadByte(uint8_t *data)
{
    if (rx_head == rx_tail)
    {
        return 0;
    }

    *data = rx_buf[rx_tail];

    rx_tail = (rx_tail + 1) % RX_BUF_SIZE;

    return 1;
}

void UART_SendString(char *s)
{
    while (*s)
    {
        while (!(USART1->SR & USART_SR_TXE));

        USART1->DR = *s++;

    }

    while (!(USART1->SR & USART_SR_TC));
}

// int UART_ReadLine(char *buf, int max_len)
// {
//     int idx = 0;

//     uint32_t timeout = 3000000;

//     while (timeout--)
//     {
//         uint8_t c;

//         if (UART_ReadByte(&c))
//         {
//             if (c == '\r')
//                 continue;

//             if (c == '\n')
//             {
//                 buf[idx] = 0;

//                 return 1;
//             }

//             if (idx < max_len - 1)
//             {
//                 buf[idx++] = c;
//             }
//         }
//     }

//     return 0;
// }


int UART_ReadLine(
    char *buf,
    int max_len,
    uint32_t timeout_ms)
{
    int idx = 0;

    uint32_t start = millis();

    while ((millis() - start) < timeout_ms)
    {
        uint8_t c;

        if (UART_ReadByte(&c))
        {
            // ignore CR
            if (c == '\r')
            {
                continue;
            }

            // line complete
            if (c == '\n')
            {
                buf[idx] = 0;

                return 1;
            }

            // append char
            if (idx < (max_len - 1))
            {
                buf[idx++] = c;
            }
            else
            {
                // overflow protection
                buf[idx] = 0;

                return -2;
            }
        }
    }

    // timeout
    return 0;
}

/* =========================================================
 *                  OTA BUTTON
 * =========================================================
 */

void OTA_Button_Init(void)
{
    RCC->APB2ENR |= RCC_APB2ENR_IOPAEN;

    // PA0 input pull-up/pull-down
    GPIOA->CRL &= ~(0xF << 0);

    // MODE = 00
    // CNF  = 10 => input pull-up/pull-down
    GPIOA->CRL |= (0x8 << 0);

    // pull-up
    GPIOA->ODR |= (1 << OTA_BUTTON_PIN);
}

int OTA_Button_Pressed(void)
{
    // Active LOW
    return !(GPIOA->IDR & (1 << OTA_BUTTON_PIN));
}


/* =========================================================
 *              FIRMWARE VALIDATION
 * =========================================================
 */

int Firmware_Is_Valid(uint32_t addr)
{
    uint32_t sp;
    uint32_t rv;

    sp = *(volatile uint32_t*)addr;

    rv = *(volatile uint32_t*)(addr + 4);

    if ((sp & 0x2FFE0000) != 0x20000000)
    {
        return 0;
    }

    if (rv < addr || rv > FLASH_END_ADDR)
    {
        return 0;
    }

    return 1;
}

void UART_Command_Loop(Boot_Metadata_t *meta)
{
    char line[128];

    while (1)
    {
        if (!UART_ReadLine(
                line,
                sizeof(line),
                1000))
        {
            continue;
        }

        // =====================================
        // GET_VERSION
        // =====================================

        if (strcmp(line, "GET_VERSION") == 0)
        {
            char response[64];

           sprintf(
                response,
                "VERSION:%s\n",
                meta->firmware_version
            );

            UART_SendString(response);

            continue;
        }
				
        // =====================================
        // START_OTA
        // =====================================

        if (strcmp(line, "START_OTA") == 0)
        {
            Metadata_Read(meta);

            meta->boot_flag = BOOT_FLAG_OTA_REQUEST;

            meta->crc = Calc_Metadata_CRC(meta);

            Metadata_Write(meta);

            delay_ms(100);

            NVIC_SystemReset();
        }
	
    }
}

/* =========================================================
 * LED
 * =========================================================
 */

void LED_Init(void)
{
    RCC->APB2ENR |= RCC_APB2ENR_IOPCEN;

    // PC13 output push-pull
    GPIOC->CRH &= ~(0xF << 20);
    GPIOC->CRH |=  (0x2 << 20);
}

void LED_Toggle(void)
{
    GPIOC->ODR ^= (1 << 13);
}

/* =========================================================
 * DELAY
 * =========================================================
 */

void delay_ms(uint32_t ms)
{
    uint32_t start = millis();

    while ((millis() - start) < ms);
}



/* =========================================================
 *                    MAIN
 * =========================================================
 */

int main(void)
{
    SystemInit();
    Boot_Metadata_t meta;
    SysTick_Config(SystemCoreClock / 1000);
    char line[128];

    UART1_Init();

    LED_Init();
    //Metadata_Init_Default();
    Metadata_Read(&meta);

    uint32_t led_prev = 0;

		while (1)
		{
				if ((millis() - led_prev) >= 500)
				{
						led_prev = millis();

						LED_Toggle();
				}

        // =========================
        // UART COMMAND
        // =========================

        if (UART_ReadLine(
                line,
                sizeof(line),
                100)) // 1 second timeout
        {
            // =====================
            // GET_VERSION
            // =====================

            if (strcmp(line, "GET_VERSION") == 0)
            {
                Metadata_Read(&meta);

                char response[64];

                sprintf(
                    response,
                    "VERSION:%s\n",
                    meta.firmware_version
                );

                UART_SendString(response);
            }
            else if (strcmp(line, "GET_METADATA") == 0)
            {
                Metadata_Read(&meta);

                char response[128];

                sprintf(
                    response,
                    "META:%08lX,%08lX,%08lX,%s\n",
                    meta.active_addr,
                    meta.rollback_addr,
                    meta.ota_addr,
                    meta.firmware_version
                );

                UART_SendString(response);
            }
            // =====================
            // START_OTA
            // =====================

            else if (strcmp(line, "START_OTA") == 0)
            {
                Metadata_Read(&meta);

                meta.boot_flag = BOOT_FLAG_OTA_REQUEST;

                meta.crc = Calc_Metadata_CRC(&meta);

                Metadata_Write(&meta);

               // UART_SendString("REBOOTING\n");

                delay_ms(1000);

                NVIC_SystemReset();
            }
        }
    }
}