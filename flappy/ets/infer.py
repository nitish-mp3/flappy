"""Turn an ETS project into Home Assistant entity proposals.

An ETS file says which addresses exist, not what a "thing" is. Entities are
built from ETS Functions where the integrator made them, then from matching
names. Every group address ends up either in an entity or in the unmapped list
with a reason; nothing is silently dropped.
"""
import hashlib
import re

from flappy.knxip.cemi import canonical, parse_group

STATUS = re.compile(r'\b(status|state|feedback|fb|info|rm|rückmeldung|response|actual|act)\b', re.I)
SETPOINT = re.compile(r'\b(set ?point|setpoint|soll\w*|target|sp)\b', re.I)
LIGHT = re.compile(r'light|lamp|led|dimm|licht|luz|cove|chandelier|spot|downlight|strip', re.I)
# Words that say what an address does, not what it belongs to.
ROLE = re.compile(r'\b(status|state|feedback|fb|info|rm|rückmeldung|response|actual|act|on/?off|switch(ing)?|'
                  r'on|off|schalten|dimm(ing|en)?|dim|brightness|helligkeit|value|wert|abs(olute)?|rel(ative)?|'
                  r'up/?down|move|auf/?ab|stop|step|position|pos|height|set ?point|setpoint|soll\w*|target|sp|'
                  r'temp(erature)?|temperatur|current|ist\w*|measured|cmd|command|control)\b', re.I)
# Main types Home Assistant can show as one value. Times, dates and compound types are not.
SENSOR_MAINS = {4, 5, 6, 7, 8, 9, 12, 13, 14, 16, 29}
SENSOR_BINARY = {(1, 2): None, (1, 5): 'problem', (1, 18): 'occupancy', (1, 19): 'window'}


def normalise_dpt(value):
    if not value:
        return None
    main, sub = value.get('main'), value.get('sub')
    if main is None:
        return None
    return f'{main}.{sub:03d}' if sub is not None else str(main)


def describe(project: dict) -> dict:
    """address -> facts gathered from the group address and its communication objects."""
    objects = project.get('communication_objects', {})
    found = {}
    for address, ga in project.get('group_addresses', {}).items():
        linked = [objects[i] for i in ga.get('communication_object_ids', []) if i in objects]
        dpt = normalise_dpt(ga.get('dpt'))
        guessed = False
        if not dpt:
            types = {normalise_dpt(d) for co in linked for d in co.get('dpts', [])} - {None}
            if types:
                dpt = sorted(types, key=lambda t: -len(t))[0]
                guessed = True
            elif any(co.get('object_size') == '1 Bit' for co in linked):
                dpt, guessed = '1', True
        flags = [co.get('flags', {}) for co in linked]
        name = ga.get('name', '')
        status = bool(STATUS.search(name)) or bool(
            flags and not any(f.get('write') for f in flags) and any(f.get('read') for f in flags))
        found[address] = dict(address=address, name=name, dpt=dpt, guessed=guessed, status=status,
                              secure=bool(ga.get('data_secure')),
                              devices=[co.get('device_address') for co in linked])
    return found


def main_type(fact):
    return int(fact['dpt'].split('.')[0]) if fact['dpt'] else None


def slot_of(fact):
    """Which role this address can play, from its datapoint type."""
    main = main_type(fact)
    sub = fact['dpt'].split('.')[1] if fact['dpt'] and '.' in fact['dpt'] else ''
    status = '_state' if fact['status'] else ''
    if main == 1:
        if sub == '008' or re.search(r'up/?down|\bmove\b|auf/?ab', fact['name'], re.I):
            return 'move'
        if sub in ('007', '017', '010') and re.search(r'stop|step', fact['name'], re.I):
            return 'stop'
        return 'switch' + status
    if main == 3:
        return 'dim'
    if main == 5 and sub in ('001', ''):
        return 'percent' + status
    if main == 9 and sub == '001':
        if SETPOINT.search(fact['name']):
            return 'setpoint' + status
        return 'temperature'
    return 'value' if main else None


def stem(name):
    text = ROLE.sub(' ', name.replace('_', ' '))
    return ' '.join(re.sub(r'[-–:|,()]+', ' ', text).split()).lower()


def entity_id(platform, addresses):
    key = platform + ':' + min(addresses.values(), key=parse_group)
    return hashlib.sha1(key.encode()).hexdigest()[:10]


def entity(platform, name, room, addresses, facts, confidence):
    dpts = {key: facts[a]['dpt'] for key, a in addresses.items() if facts[a]['dpt']}
    if any(facts[a]['guessed'] for a in addresses.values()) and confidence == 'high':
        confidence = 'medium'
    return dict(id=entity_id(platform, addresses), platform=platform, name=name.strip() or 'Unnamed',
                room=room, addresses=addresses, dpt=dpts, confidence=confidence,
                enabled=confidence != 'low')


def build(name, room, members, facts, confidence):
    """One group of related addresses -> (entities, leftover addresses)."""
    slots, extra = {}, []
    for address in members:
        slot = slot_of(facts[address])
        if slot is None or slot == 'value' or slot in slots:
            extra.append(address)
        else:
            slots[slot] = address
    result = []

    def take(mapping):
        return {key: slots.pop(source) for key, source in mapping.items() if source in slots}

    if 'move' in slots:
        parts = take(dict(move='move', stop='stop', position='percent', position_state='percent_state'))
        if 'stop' not in parts and 'switch' in slots:
            parts['stop'] = slots.pop('switch')
        result.append(entity('cover', name, room, parts, facts, confidence))
    if 'temperature' in slots and ('setpoint' in slots or 'setpoint_state' in slots):
        parts = take(dict(temperature='temperature', setpoint='setpoint', setpoint_state='setpoint_state'))
        if 'setpoint' not in parts:
            parts['setpoint'] = parts['setpoint_state']
        result.append(entity('climate', name, room, parts, facts, confidence))
    if 'switch' in slots:
        dimmable = any(k in slots for k in ('percent', 'percent_state', 'dim'))
        parts = take(dict(switch='switch', switch_state='switch_state', brightness='percent',
                          brightness_state='percent_state', dim='dim'))
        platform = 'light' if dimmable or LIGHT.search(name) else 'switch'
        result.append(entity(platform, name, room, parts, facts, confidence))

    # Whatever is left stands on its own.
    for slot, address in slots.items():
        fact, main = facts[address], main_type(facts[address])
        if main == 1:
            sub = fact['dpt'].split('.')[1] if '.' in fact['dpt'] else None
            device_class = SENSOR_BINARY.get((1, int(sub))) if sub else None
            if fact['status'] or (sub and (1, int(sub)) in SENSOR_BINARY):
                item = entity('binary_sensor', fact['name'], room, dict(value_state=address), facts, confidence)
                if device_class:
                    item['device_class'] = device_class
            else:
                item = entity('switch', fact['name'], room, dict(switch=address), facts, 'low')
            result.append(item)
        elif main == 3:
            extra.append(address)
        elif main in SENSOR_MAINS:
            result.append(entity('sensor', fact['name'], room, dict(value_state=address), facts,
                                 'medium' if confidence != 'low' else 'low'))
    for address in extra:
        fact = facts[address]
        if main_type(fact) in SENSOR_MAINS:
            result.append(entity('sensor', fact['name'], room, dict(value_state=address), facts, 'low'))
    used = {a for item in result for a in item['addresses'].values()}
    return result, [a for a in members if a not in used]


def reason(fact):
    if not fact['dpt']:
        return 'No datapoint type in the project. Set it in ETS and import again.'
    if main_type(fact) == 3:
        return 'Relative dimming step without a matching switch address.'
    if main_type(fact) in (17, 18):
        return 'Scene address: trigger it from a keypad or automation.'
    return 'No matching Home Assistant entity type.'


def rooms(project):
    """space identifier -> space name, and device address -> space name."""
    by_space, by_device = {}, {}

    def walk(spaces):
        for space in spaces.values():
            by_space[space.get('identifier')] = space.get('name', '')
            for device in space.get('devices', []):
                by_device[device] = space.get('name', '')
            walk(space.get('spaces', {}))

    walk(project.get('locations', {}))
    return by_space, by_device


def three_level(project):
    """The same project with two-level or free-style addresses rewritten."""
    def keys(table):
        return {canonical(address): value for address, value in table.items()}
    return dict(project, group_addresses=keys(project.get('group_addresses', {})),
                functions={ident: dict(function, group_addresses=keys(function.get('group_addresses', {})))
                           for ident, function in project.get('functions', {}).items()})


def infer(project: dict) -> dict:
    project = three_level(project)
    facts = describe(project)
    by_space, by_device = rooms(project)
    entities, unmapped, used = [], [], set()
    secure = [a for a, f in facts.items() if f['secure']]
    for address in secure:
        unmapped.append(dict(address=address, name=facts[address]['name'], dpt=facts[address]['dpt'],
                             reason='KNX Data Secure address: not supported by the Flappy engine yet.'))
        used.add(address)

    def add(name, room, members, confidence):
        made, left = build(name, room, members, facts, confidence)
        entities.extend(made)
        used.update(a for a in members if a not in left)

    for function in project.get('functions', {}).values():
        members = [a for a in function.get('group_addresses', {}) if a in facts and a not in used]
        if members:
            add(function.get('name', ''), by_space.get(function.get('space_id'), ''), members, 'high')

    groups = {}
    for address, fact in facts.items():
        if address not in used:
            groups.setdefault(stem(fact['name']) or address, []).append(address)
    for members in groups.values():
        members.sort(key=parse_group)
        first = facts[members[0]]
        room = next((by_device[d] for a in members for d in facts[a]['devices'] if d in by_device), '')
        title = ' '.join(ROLE.sub(' ', first['name']).split()) or first['name']
        add(title, room, members, 'medium' if len(members) > 1 else 'low' if first['guessed'] else 'medium')

    for address, fact in facts.items():
        if address not in used:
            unmapped.append(dict(address=address, name=fact['name'], dpt=fact['dpt'], reason=reason(fact)))
    entities.sort(key=lambda e: (e['room'], e['name']))
    unmapped.sort(key=lambda u: parse_group(u['address']))
    return dict(entities=entities, unmapped=unmapped,
                names={a: f['name'] for a, f in facts.items()}, total_addresses=len(facts))
