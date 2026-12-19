# SPDX-License-Identifier: GPL-2.0-or-later
"""SDK-owned schema-v1 A32 token diagnostics after complete native validation.

Only the matching backend invokes this internal decoder. Active register banks
and explicitly mapped CP15 storage aliases are distinct from banked shadows.
"""
from hashlib import sha256

BANKS = ('usr_sys', 'svc', 'abt', 'und', 'irq', 'fiq', 'hyp', 'mon')
MODE_BANK = {0x10: 0, 0x1f: 0, 0x13: 1, 0x17: 2, 0x1b: 3,
             0x12: 4, 0x11: 5, 0x1a: 6, 0x16: 7}
# Exact CP15 MRC encodings from target/arm/helper.c, not A64 diagnostic aliases.
REGISTERS = {'DFSR': (5, 0, 0, 0), 'IFSR': (5, 0, 0, 1),
             'DFAR': (6, 0, 0, 0), 'IFAR': (6, 0, 0, 2),
             'SCTLR': (1, 0, 0, 0), 'TTBR0': (2, 0, 0, 0),
             'TTBR1': (2, 0, 0, 1), 'TTBCR': (2, 0, 0, 2),
             'DACR': (3, 0, 0, 0), 'VBAR': (12, 0, 0, 0)}


def _diagnostic_fields(token):
    if type(token) is not bytes or not 0 < len(token) <= 1024 * 1024 + 32:
        raise ValueError('bounded native token required')
    raw = token[32:]
    if (len(raw) < 1372 or raw[:8] != b'HHA32CP\0'
            or int.from_bytes(raw[8:12], 'big') != 1
            or int.from_bytes(raw[12:16], 'big') != len(raw)):
        raise ValueError('unsupported cohort A32 token schema')

    def word(at, width=4):
        if not 0 <= at <= at + width <= len(raw):
            raise ValueError('token field exceeds native envelope')
        return int.from_bytes(raw[at:at+width], 'big')

    count = word(1368)
    if count > 32768 or 1372 + count * 16 > len(raw):
        raise ValueError('invalid native CPREG catalogue bounds')
    catalogue = {}
    for i in range(count):
        offset = 1372 + i * 16
        key, value = word(offset, 8), word(offset + 8, 8)
        if key in catalogue:
            raise ValueError('duplicate native CPREG identity')
        catalogue[key] = value
    banks = {name: {'spsr_shadow': word(432+i*8, 8),
                    'sp_shadow': word(496+i*4),
                    'lr_shadow': word(528+i*4)} for i, name in enumerate(BANKS)}
    cpsr = word(88)
    mode = cpsr & 31
    if mode not in MODE_BANK:
        raise ValueError('native token has unknown mode')
    registers = {f'r{i}': word(100+i*4) for i in range(13)}
    registers.update(sp=word(152), lr=word(156), pc=word(160), cpsr=cpsr)
    active = {'mode': mode, 'bank': BANKS[MODE_BANK[mode]],
              'sp': registers['sp'], 'lr': registers['lr'],
              'spsr': None if mode in (0x10, 0x1f) else word(428)}
    cp15 = {}
    for name, (crn, crm, opc1, opc2) in REGISTERS.items():
        for ns in (0, 1):
            key = (0x4020000000000000 | ns << 29 | 15 << 16
                   | crn << 11 | crm << 7 | opc1 << 3 | opc2)
            item = {'available': key in catalogue, 'catalogue_id': hex(key),
                    'encoding': {'cp': 15, 'crn': crn, 'crm': crm,
                                 'opc1': opc1, 'opc2': opc2, 'ns': ns}}
            if key in catalogue:
                item['value'] = catalogue[key]
            else:
                item['reason'] = 'exact A32 encoding absent from migration catalogue; no alias inference'
            cp15[name + ('_NS' if ns else '_S')] = item
    # Exact QEMU CPUARMState storage unions and helper.c migration entries.
    # These are explicit cohort schema relationships, not FAR/ESR name guesses.
    # A32 aliases read the low word of these native 64-bit storage records.
    for name, op1, crn, crm, op2 in (
        ('DFSR_S',6,5,2,0),('DFSR_NS',0,5,2,0),
        ('SCTLR_NS',0,1,0,0),('TTBR0_NS',0,2,0,0),
        ('TTBR1_NS',0,2,0,1),('TTBCR_S',6,2,0,2),
        ('TTBCR_NS',0,2,0,2),('VBAR_NS',0,12,0,0),
    ):
        item=cp15[name]
        key=0x6030000000130000|3<<14|op1<<11|crn<<7|crm<<3|op2
        if not item['available'] and key in catalogue:
            item.update(available=True,value=catalogue[key]&0xffffffff,
                        storage_alias={'catalogue_id':hex(key),'transform':'low32',
                                       'authority':'QEMU CPUARMState unions and ARMCPRegInfo fieldoffsets'})
            item.pop('reason',None)
    return {'version': 1, 'token_sha256': sha256(token).hexdigest(),
            'authority': 'detached complete native-validated A32 token; no restore/run',
            'registers': registers, 'active': active, 'banked_shadows': banks,
            'cp15_registers': cp15,
            'exception_delivery': {'syndrome': word(700, 8), 'virtual_address': word(708, 8),
                                   'fault_status': word(716), 'target_el': word(720)},
            'catalogue_count': count,
            'limitations': ['shadow banks are not necessarily current active bank values',
                            'a checkpoint alone cannot establish fault order or execution history',
                            'unmapped storage aliases remain explicitly unavailable']}
