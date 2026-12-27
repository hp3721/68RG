/* Wireless identity comes only from a selected, authenticated route whose
 * transport notification also matched the peer. The CM serial has to match
 * in full. Never use a phone label to resolve a permission. */
struct native_usb {
    char name[192], vendor[16], product[16], serial[48];
    uint8_t use, skip;
};
_Static_assert(sizeof(struct native_usb) == 0x112, "A14 USB settings");
static bool apple_key(const struct native_usb *r, char id[41])
{
    if (r->vendor[4] || strncasecmp(r->vendor, "05ac", 4) || strnlen(r->product, 16) != 4 ||
        strspn(r->product, "0123456789abcdefABCDEF") != 4)
        return false;
    return gr86_phone_id(id, r->serial, strnlen(r->serial, sizeof r->serial));
}
static void *snapshot_usb(struct native_usb rows[LIMIT])
{
    void (*get)(void *, struct native_usb *) =
        dlsym(RTLD_DEFAULT, DATA "13GetDeviceInfoEP16S_USB_DEVICEINFO");
    if (!get)
        return NULL;
    pthread_mutex_lock(&lock);
    bool valid = symbols();
    pthread_mutex_unlock(&lock);
    void *data = valid ? api.data() : NULL;
    if (data)
        get(data, rows);
    return data;
}
/* Called immediately before stock CM dispatch. A saved refusal, a full
 * list, or any existing native entry always stays under stock control. */
void gr86_share_usb(const unsigned char *cm)
{
    struct native_usb phone = {0}, rows[LIMIT] = {0}, evicted = {0};
    memcpy(phone.vendor, cm, sizeof phone.vendor);
    memcpy(phone.product, cm + 16, sizeof phone.product);
    memcpy(phone.serial, cm + 32, sizeof phone.serial);
    char id[41];
    if (!apple_key(&phone, id))
        return;
    void (*add)(void *, struct native_usb *, struct native_usb *) =
        dlsym(RTLD_DEFAULT, DATA "17AddCarPlaySettingEP16S_USB_DEVICEINFOS1_");
    void *data = snapshot_usb(rows);
    if (!add || !data)
        return;
    for (int i = 0; i < LIMIT; i++) {
        char key[41];
        if (gr86_phone_id(key, rows[i].serial, strnlen(rows[i].serial, sizeof rows[i].serial)) &&
            !strcmp(key, id))
            return;
    }
    if (memcmp(&rows[LIMIT - 1], &(struct native_usb){0}, sizeof *rows))
        return;
    pthread_mutex_lock(&lock);
    int i = load_store() ? by_phone(id) : -1;
    if (i >= 0 && records.rows[i].allow && records.rows[i].skip) {
        if (!read_label(records.rows[i].key, phone.name))
            strcpy(phone.name, "iPhone");
        phone.use = phone.skip = 1;
    }
    pthread_mutex_unlock(&lock);
    if (phone.use)
        add(data, &phone, &evicted);
}
static bool usb_allow_matches(const char *id, uint8_t skip)
{
    struct native_usb rows[LIMIT] = {0};
    if (!snapshot_usb(rows))
        return false;
    bool found = false;
    for (int i = 0; i < LIMIT; i++) {
        char key[41];
        if (!gr86_phone_id(key, rows[i].serial, strnlen(rows[i].serial, sizeof rows[i].serial)) ||
            strcmp(key, id))
            continue;
        if (found || !apple_key(&rows[i], key) || rows[i].use != 1 || rows[i].skip != skip)
            return false;
        found = true;
    }
    return found;
}
static bool remembered_usb(const char *id)
{
    return usb_allow_matches(id, 1);
}

/* An edit to a shared native row takes effect on the next route. Require
 * the factory to have saved that exact choice. A stale reply cannot undo
 * a concurrent change, revive a deleted row, or authorize a pending route. */
static void sync_usb_choice(const struct record *before, uint8_t skip)
{
    if (!before->phone[0] || !usb_allow_matches(before->phone, skip))
        return;
    pthread_mutex_lock(&lock);
    int i = load_store() ? by_phone(before->phone) : -1;
    if (i >= 0 && !memcmp(before, &records.rows[i], sizeof *before) &&
        (!before->allow || before->skip != skip)) {
        struct catalog next = records;
        next.rows[i].allow = 1;
        next.rows[i].skip = skip;
        if (!commit(&next) && !skip)
            revocation_failed = true;
    }
    pthread_mutex_unlock(&lock);
}

/* Caller holds lock. Never replace a prior peer or an explicit decision.
 * Use a separate local key so native edits can revoke the wireless route. */
static bool import_usb(const char id[41])
{
    if (request.result || request.answered || by_address(request.address) >= 0 || by_phone(id) >= 0)
        return false;
    struct catalog next = records;
    for (int i = 0; i < LIMIT; i++) {
        struct record *r = &next.rows[i];
        if (r->key[0])
            continue;
        if (!prompt_id(r->key))
            return false;
        r->key[0] = 'W';
        if (by_key(r->key) >= 0)
            return false;
        strcpy(r->phone, id);
        memcpy(r->address, request.address, 6);
        r->allow = r->skip = 1;
        if (!commit(&next))
            return false;
        strcpy(request.phone, id);
        request.result = 1;
        return true;
    }
    return false;
}
