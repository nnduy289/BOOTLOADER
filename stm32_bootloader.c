#include "stm32f10x.h"
#include <stdint.h>
#include <string.h>
#include <stdbool.h>
/* =========================================================
 *                    FLASH LAYOUT
 * =========================================================
 *
 * 0x08000000 ---------------- Bootloader
 * 0x08003C00 ---------------- Metadata (1KB)
 * 0x08004000 ---------------- Slot A
 * 0x08010000 ---------------- Slot B
 * 0x0801C000 ---------------- Slot C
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



/* =========================================================
 *                      SYSTICK HANDLER
 * =========================================================
 */
volatile uint32_t g_ms_ticks = 0;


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
    uint32_t ota_addr; //for receiving OTA data directly to flash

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

void Jump_To_App(uint32_t app_addr);

int Firmware_Is_Valid(uint32_t addr);

void OTA_From_UART(Boot_Metadata_t *meta);

void OTA_Button_Init(void);
int OTA_Button_Pressed(void);

void SysTick_Handler(void)
{
    g_ms_ticks++;
}
uint32_t millis(void)
{
    return g_ms_ticks;
}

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
    meta.ota_addr = SLOT_C_ADDR;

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

uint32_t Get_OTA_Slot(Boot_Metadata_t *meta)
{
    return meta->ota_addr;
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
 *                  HEX PARSER
 * =========================================================
 */

uint8_t hex_to_byte(char h, char l)
{
    uint8_t hi;
    uint8_t lo;

    hi = (h >= 'A') ? (h - 'A' + 10) : (h - '0');
    lo = (l >= 'A') ? (l - 'A' + 10) : (l - '0');

    return (hi << 4) | lo;
}

uint8_t Hex_ParseLine(char *line, HexRecord_t *rec)
{
    if (line[0] != ':')
    {
        return 0;
    }

    rec->length = hex_to_byte(line[1], line[2]);

    rec->address =
        (hex_to_byte(line[3], line[4]) << 8) |
         hex_to_byte(line[5], line[6]);

    rec->type = hex_to_byte(line[7], line[8]);

    uint8_t checksum = 0;

    checksum += rec->length;

    checksum += (rec->address >> 8) & 0xFF;
    checksum += rec->address & 0xFF;

    checksum += rec->type;

    for (int i = 0; i < rec->length; i++)
    {
        rec->data[i] =
            hex_to_byte(line[9 + i*2],
                        line[10 + i*2]);

        checksum += rec->data[i];
    }

    checksum = (~checksum + 1) & 0xFF;

    uint8_t recv_checksum =
        hex_to_byte(line[9 + rec->length * 2],
                    line[10 + rec->length * 2]);

    if (checksum != recv_checksum)
    {
        return 0;
    }

    return 1;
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

void Jump_To_App(uint32_t app_addr)
{
    uint32_t app_sp;
    uint32_t app_entry;

    void (*app_func)(void);

    app_sp    = *(volatile uint32_t*)app_addr;
    app_entry = *(volatile uint32_t*)(app_addr + 4);

    app_func = (void*)app_entry;

    __disable_irq();

    // stop systick
    SysTick->CTRL = 0;
    SysTick->LOAD = 0;
    SysTick->VAL  = 0;

    // disable USART1 completely
    USART1->CR1 = 0;
    USART1->CR2 = 0;
    USART1->CR3 = 0;

    // clear pending flags
    USART1->SR = 0;

    // clear software UART buffer
    rx_head = 0;
    rx_tail = 0;

    // disable NVIC
    NVIC_DisableIRQ(USART1_IRQn);
    NVIC_ClearPendingIRQ(USART1_IRQn);

    // clear all irq
    for (int i = 0; i < 8; i++)
    {
        NVIC->ICER[i] = 0xFFFFFFFF;
        NVIC->ICPR[i] = 0xFFFFFFFF;
    }

    SCB->VTOR = app_addr;

    __set_MSP(app_sp);

    __enable_irq();

    app_func();
}


/* =========================================================
 *                    OTA
 * =========================================================
 */

void OTA_From_UART(Boot_Metadata_t *meta)
{
    HexRecord_t rec;

    uint32_t extended_addr = 0;

    uint32_t target_slot;

    char line[600];

    bool first_data_checked = false;
    
    uint32_t slot_end;

    if(target_slot == SLOT_A_ADDR)
        slot_end = SLOT_B_ADDR;
    else if(target_slot == SLOT_B_ADDR)
        slot_end = SLOT_C_ADDR;
    else
        slot_end = FLASH_END_ADDR;
    
    target_slot = Get_OTA_Slot(meta);
		
	g_ota_target_slot = target_slot;

    meta->ota_state = OTA_STATE_UPDATING;

    meta->crc = Calc_Metadata_CRC(meta);

    Metadata_Write(meta);

    Flash_Erase_Slot(target_slot);
    UART_SendString("READY\n");
    //============================
    //TODO: add timeout and retry mechanism
    //============================
    
    while (1)
    {
        if (!UART_ReadLine(line, sizeof(line), 3000))
        {
            //TIMEOUT
            meta->ota_state = OTA_STATE_PENDING;
            meta->boot_flag = BOOT_FLAG_PENDING_APP;
            Metadata_Write(meta);
            break;
           
        }

        if (!Hex_ParseLine(line, &rec))
        {
            UART_SendString("ERR\n");

            continue;
        }

        if (rec.type == 0x00)
        {
            uint32_t real_addr;

            real_addr = extended_addr + rec.address;

            if (!first_data_checked)
            {
                first_data_checked = true;

                if (real_addr != target_slot)
                {
                    UART_SendString("Wrong OTA Address\n");

                    meta->ota_state = OTA_STATE_ROLLBACK;
                    meta->crc = Calc_Metadata_CRC(meta);

                    Metadata_Write(meta);

                    NVIC_SystemReset();
                }
            }

            if ((real_addr >= target_slot) &&
                (real_addr < slot_end))
            {
                Flash_Write(real_addr,
                            rec.data,
                            rec.length);
            }

            UART_SendString("OK\n");
        }
        else if (rec.type == 0x04)
        {
            extended_addr =
                ((uint32_t)rec.data[0] << 24) |
                ((uint32_t)rec.data[1] << 16);

            UART_SendString("OK\n");
        }
        else if (rec.type == 0x01)
        {
            UART_SendString("OK\n");

            break;
        }
        else
        {
            UART_SendString("OK\n");
        }
    }

    if (!Firmware_Is_Valid(g_ota_target_slot))
    {
        UART_SendString("INVALID\n");

        meta->ota_state = OTA_STATE_ROLLBACK;

        meta->crc = Calc_Metadata_CRC(meta);
        meta->active_addr = meta->rollback_addr;
        Metadata_Write(meta);
       
        NVIC_SystemReset();
    }

}
void UART_Command_Loop(Boot_Metadata_t *meta)
{
    
    char line[128];
    
    while (1)
    {
        if (!UART_ReadLine(
                line,
                sizeof(line), 3000))
        {
            continue;
        }
				
		// =====================================
        // SET_VERSION
        // =====================================
        if (strncmp(line, "SET_VERSION:", 12) == 0)
        {
                memset(pending_version, 0, sizeof(pending_version));

                strncpy(
                        pending_version,
                        line + 12,
                        sizeof(pending_version) - 1
                );

                UART_SendString("VERSION_OK\n");

                continue;
        }
				
        if (strcmp(line, "COMMIT") == 0)
        {
                if (g_ota_target_slot == 0)
                {
                        UART_SendString("COMMIT_FAIL\n");
                        continue;
                }

                meta->ota_addr = meta->rollback_addr;
                meta->rollback_addr = meta->active_addr;
                meta->active_addr = g_ota_target_slot;

                strncpy(
                        meta->firmware_version,
                        pending_version,
                        sizeof(meta->firmware_version) - 1
                );

                meta->firmware_version[
                        sizeof(meta->firmware_version) - 1
                ] = 0;

                meta->crc = Calc_Metadata_CRC(meta);
                meta->ota_state = OTA_STATE_VALID;
                meta->boot_flag = BOOT_FLAG_NORMAL;
                Metadata_Write(meta);
                
                UART_SendString("COMMIT_OK\n");
                
                //Jump_To_App(meta->active_addr);
                        
                NVIC_SystemReset();
        }
    }
}



/* =========================================================
 *                    MAIN
 * =========================================================
 */

int main(void)
{
    Boot_Metadata_t meta;
    SystemInit();
    UART1_Init();
    SysTick_Config(SystemCoreClock / 1000);

   while(1){
     Metadata_Read(&meta);
         if (meta.magic != METADATA_MAGIC)
    {
        Metadata_Init_Default();

        Metadata_Read(&meta);
    }

    // if (meta.crc != Calc_Metadata_CRC(&meta))
    // {
    //     Metadata_Init_Default();

    //     Metadata_Read(&meta);
    // }

    
    //rollback if firmware not valid in OTA slot, not rollback when crash firmware
    if (meta.ota_state == OTA_STATE_ROLLBACK)
    {
        if(Firmware_Is_Valid(meta.active_addr))
        {
            meta.ota_state = OTA_STATE_VALID;
            meta.crc = Calc_Metadata_CRC(&meta);
            Metadata_Write(&meta);
            NVIC_SystemReset();
        }else{
            Rollback(&meta);
            NVIC_SystemReset();
        }
    }
    
    if (meta.boot_flag == BOOT_FLAG_OTA_REQUEST)
    {
        meta.boot_flag = BOOT_FLAG_NORMAL;
        meta.crc = Calc_Metadata_CRC(&meta);

        Metadata_Write(&meta);
        OTA_From_UART(&meta);
        if(meta.boot_flag == BOOT_FLAG_NORMAL){
            UART_Command_Loop(&meta);
        }
    }
    if(meta.boot_flag == BOOT_FLAG_PENDING_APP)
        {
            meta.boot_flag = BOOT_FLAG_NORMAL;
            Metadata_Write(&meta);
            NVIC_SystemReset();
        }
        
    
    
    Jump_To_App(meta.active_addr);
    
   }
   
}