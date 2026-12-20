/* Emulator-only AirPlay SETUP milestone. Logs allowlisted metadata only. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>

typedef int32_t (*setup_fn)(void *, void *, void *);
typedef int32_t (*start_fn)(void *, void *);
typedef int32_t (*header_parse_fn)(void *);
typedef int32_t (*sap_exchange_fn)(void *, const void *, size_t,
                                   void **, size_t *, void *);
typedef int32_t (*response_init_fn)(void *, const char *, int32_t,
                                    const char *);
typedef int32_t (*response_send_fn)(void *);
typedef int32_t (*message_write_fn)(void *, void *, void *);
typedef int32_t (*screen_setup_fn)(void *, void *, int32_t);
typedef int32_t (*screen_security_fn)(void *, const void *, size_t);
typedef int32_t (*server_socket_fn)(int32_t, int32_t, int32_t, int32_t,
                                    int32_t *, int32_t, int32_t *);
typedef int32_t (*platform_control_fn)(void *, int32_t, const void *,
                                       const void *, const void *, void *);
typedef int32_t (*session_send_command_fn)(void *, const void *,
                                           const void *, void *);
typedef void *(*cf_retain_fn)(const void *);
typedef void (*cf_release_fn)(const void *);
typedef int32_t (*resource_mode_fn)(void *, int32_t, int32_t, int32_t,
                                    int32_t, int32_t, const void *,
                                    void (*)(int32_t, const void *, void *),
                                    void *);
typedef int32_t (*request_ui_fn)(void *, const void *,
                                 void (*)(int32_t, const void *, void *),
                                 void *);
typedef int (*thread_create_fn)(pthread_t *, const pthread_attr_t *,
                                void *(*)(void *), void *);
typedef int (*thread_detach_fn)(pthread_t);
typedef int32_t (*audio_stream_fn)(void *);
typedef int (*connect_fn)(int, const struct sockaddr *, socklen_t);
typedef ssize_t (*send_fn)(int, const void *, size_t, int);
typedef ssize_t (*sendto_fn)(int, const void *, size_t, int,
                             const struct sockaddr *, socklen_t);
typedef ssize_t (*recvmsg_fn)(int, struct msghdr *, int);
typedef long (*cf_count_fn)(const void *);
typedef unsigned long (*cf_type_fn)(const void *);
typedef unsigned long (*cf_type_id_fn)(void);
typedef void (*cf_keys_fn)(const void *, const void **, const void **);
typedef unsigned char (*cf_string_fn)(const void *, char *, long, unsigned int);
typedef const void *(*cf_array_at_fn)(const void *, long);
typedef unsigned char (*cf_number_get_fn)(const void *, int, void *);
typedef void *(*cf_plist_create_data_fn)(const void *, const void *,
                                        unsigned long, unsigned long, void **);

/* The stock systemd service writes stderr to the journal. The disposable
 * combined emulator can also mirror this probe's allowlisted metadata to
 * its serial console. Never redirect the service's other output there. */
static void probe_write(const void *line, size_t size)
{
    int saved = errno;
    syscall(SYS_write, 2, line, size);
    const char *enabled = getenv("GR86_AIRPLAY_PROBE_SERIAL");
    if (enabled && strcmp(enabled, "1") == 0) {
        int fd = open("/dev/ttyS0", O_WRONLY | O_NONBLOCK | O_CLOEXEC);
        if (fd >= 0) {
            syscall(SYS_write, fd, line, size);
            close(fd);
        }
    }
    errno = saved;
}

/* The A14 HTTP connection queues its response message at +0x128. Keep the
 * pointer only in process memory to correlate the later asynchronous write.
 * Neither the message nor its iov/body is read or logged. */
static _Atomic(long) setup_response_tid;
static _Atomic(void *) setup_message_pending;
static _Atomic(long) active_setup_tid;
static _Atomic(int) setup_calls;
static _Atomic(int) timing_fd=-1;
static _Atomic(int) timing_send_calls;
static _Atomic(int) timing_send_success;
static _Atomic(int) timing_recv_calls;
static _Atomic(int) timing_recv_success;
static _Atomic(int) native_screen_requested;

/* Emulator-only native mode handoff. The trigger is an accepted stock
 * modesChanged event after SETUP, never a timer or a host-written RTSP body.
 * Both commands use the A14 receiver's existing exported implementation.
 * One retained session reference survives until the async completion. */
static void native_screen_log(const char *stage, int32_t result)
{
    char line[112];
    int size=snprintf(line,sizeof line,
        "GR86 AirPlay native screen stage=%s result=%ld\n",stage,(long)result);
    if (size>0 && (size_t)size<sizeof line) probe_write(line,(size_t)size);
}

static void native_screen_finish(int32_t result, const void *response,
                                 void *context)
{
    (void)response;
    native_screen_log("request_ui_complete",result);
    cf_release_fn release=(cf_release_fn)dlsym(RTLD_DEFAULT,"CFRelease");
    if (release) release(context);
    if (result) atomic_store(&native_screen_requested,0);
}

/* The completion can run on the receiver's command loop. RequestUI may wait
 * for that same loop, so call it from a detached worker and return promptly. */
static void *native_screen_request_ui_worker(void *session)
{
    cf_retain_fn retain=(cf_retain_fn)dlsym(RTLD_DEFAULT,"CFRetain");
    cf_release_fn release=(cf_release_fn)dlsym(RTLD_DEFAULT,"CFRelease");
    request_ui_fn request=(request_ui_fn)dlsym(
        RTLD_NEXT,"AirPlayReceiverSessionRequestUI");
    /* Keep the session alive until the synchronous call returns, even if
     * its completion fires before that return and drops the callback ref. */
    void *caller_ref=(retain && release) ? retain(session) : NULL;
    native_screen_log("request_ui_enter",request && caller_ref ? 0 : -1);
    int32_t sent=(request && caller_ref) ?
        request(session,NULL,native_screen_finish,session) : -1;
    native_screen_log("request_ui_sent",sent);
    if (caller_ref) release(caller_ref);
    if (sent) {
        if (release) release(session);
        atomic_store(&native_screen_requested,0);
    }
    return NULL;
}

static void native_screen_released(int32_t result, const void *response,
                                   void *context)
{
    (void)response;
    native_screen_log("untake_complete",result);
    if (!result) {
        thread_create_fn create=(thread_create_fn)dlsym(
            RTLD_DEFAULT,"pthread_create");
        thread_detach_fn detach=(thread_detach_fn)dlsym(
            RTLD_DEFAULT,"pthread_detach");
        pthread_t thread;
        int status=(create && detach) ?
            create(&thread,NULL,native_screen_request_ui_worker,context) : -1;
        native_screen_log("request_ui_worker",status);
        if (!status) {
            (void)detach(thread);
            return;
        }
    }
    cf_release_fn release=(cf_release_fn)dlsym(RTLD_DEFAULT,"CFRelease");
    if (release) release(context);
    atomic_store(&native_screen_requested,0);
}

static void *native_screen_worker(void *session)
{
    resource_mode_fn change=(resource_mode_fn)dlsym(
        RTLD_NEXT,"AirPlayReceiverSessionChangeResourceMode");
    /* Public AirPlay enums: MainScreen=1, Untake=2, NotApplicable=0. */
    int32_t sent=change ? change(session,1,2,0,0,0,NULL,
                                 native_screen_released,session) : -1;
    native_screen_log("untake_sent",sent);
    if (sent) {
        cf_release_fn release=(cf_release_fn)dlsym(RTLD_DEFAULT,"CFRelease");
        if (release) release(session);
        atomic_store(&native_screen_requested,0);
    }
    return NULL;
}

static void native_screen_after_modes(void *session)
{
    const char *enabled=getenv("GR86_NATIVE_SCREEN_REQUEST");
    if (!enabled || strcmp(enabled,"1") ||
        atomic_load(&setup_calls)<1 ||
        atomic_exchange(&native_screen_requested,1)) return;
    cf_retain_fn retain=(cf_retain_fn)dlsym(RTLD_DEFAULT,"CFRetain");
    cf_release_fn release=(cf_release_fn)dlsym(RTLD_DEFAULT,"CFRelease");
    thread_create_fn create=(thread_create_fn)dlsym(RTLD_DEFAULT,"pthread_create");
    thread_detach_fn detach=(thread_detach_fn)dlsym(RTLD_DEFAULT,"pthread_detach");
    if (!session || !retain || !release || !create || !detach) {
        native_screen_log("unavailable",-1);
        atomic_store(&native_screen_requested,0);
        return;
    }
    void *held=retain(session);
    pthread_t thread;
    int status=held ? create(&thread,NULL,native_screen_worker,held) : -1;
    if (status) {
        if (held) release(held);
        native_screen_log("worker_start",status);
        atomic_store(&native_screen_requested,0);
        return;
    }
    (void)detach(thread);
    native_screen_log("triggered",0);
}

static int inside_setup(void)
{
    return atomic_load(&active_setup_tid) == syscall(SYS_gettid);
}

static void stage_marker(const char *stage, const char *phase, int32_t result)
{
    char line[128];
    int size=snprintf(line,sizeof line,
        "GR86 AirPlay SETUP stage=%s phase=%s result=%ld\n",
        stage,phase,(long)result);
    if (size>0 && (size_t)size<sizeof line)
        probe_write(line,(size_t)size);
}

static const char *platform_command_kind(const void *command)
{
    cf_type_fn type=(cf_type_fn)dlsym(RTLD_DEFAULT,"CFGetTypeID");
    cf_type_id_fn string_type=(cf_type_id_fn)dlsym(RTLD_DEFAULT,
                                                  "CFStringGetTypeID");
    cf_string_fn string=(cf_string_fn)dlsym(RTLD_DEFAULT,
                                          "CFStringGetCString");
    if (!command || !type || !string_type || !string ||
        type(command)!=string_type()) return "platform_other";
    char value[64]={0};
    if (!string(command,value,sizeof value,0x08000100))
        return "platform_other";
    if (!strcmp(value,"setUpStreams")) return "platform_setup";
    if (!strcmp(value,"tearDownStreams")) return "platform_teardown";
    if (!strcmp(value,"requestUI")) return "request_ui";
    if (!strcmp(value,"stopUI")) return "stop_ui";
    if (!strcmp(value,"changeModes")) return "change_modes";
    if (!strcmp(value,"modesChanged")) return "modes_changed";
    if (!strcmp(value,"iAPSendMessage")) return "iap_send";
    if (!strcmp(value,"updateFeedback")) return "feedback";
    if (!strcmp(value,"setHIDInputMode")) return "hid_input_mode";
    return "platform_other";
}

/* Only the two public resource IDs and three public owner enum values are
 * classified. Other values, dictionaries and phone-supplied strings remain
 * in the receiver process. -1 means absent; -2 means unrecognized. */
static int public_mode_enum(const void *value, int resource,
                            cf_type_fn type, unsigned long number_id,
                            unsigned long string_id, cf_number_get_fn number,
                            cf_string_fn string)
{
    if (!value) return -1;
    if (type(value)==number_id) {
        int64_t n=0;
        if (number(value,4,&n) && n>=0 && n<=2) return (int)n;
        return -2;
    }
    if (type(value)==string_id) {
        char label[32]={0};
        if (!string(value,label,sizeof label,0x08000100)) return -2;
        if (resource) {
            if (!strcasecmp(label,"mainScreen")) return 1;
            if (!strcasecmp(label,"mainAudio")) return 2;
        } else {
            if (!strcasecmp(label,"none")) return 0;
            if (!strcasecmp(label,"controller")) return 1;
            if (!strcasecmp(label,"accessory")) return 2;
        }
    }
    return -2;
}

static void describe_received_modes(const void *params)
{
    cf_count_fn dict_count=(cf_count_fn)dlsym(RTLD_DEFAULT,"CFDictionaryGetCount");
    cf_count_fn array_count=(cf_count_fn)dlsym(RTLD_DEFAULT,"CFArrayGetCount");
    cf_type_fn type=(cf_type_fn)dlsym(RTLD_DEFAULT,"CFGetTypeID");
    cf_type_id_fn dict_type=(cf_type_id_fn)dlsym(RTLD_DEFAULT,"CFDictionaryGetTypeID");
    cf_type_id_fn array_type=(cf_type_id_fn)dlsym(RTLD_DEFAULT,"CFArrayGetTypeID");
    cf_type_id_fn number_type=(cf_type_id_fn)dlsym(RTLD_DEFAULT,"CFNumberGetTypeID");
    cf_type_id_fn string_type=(cf_type_id_fn)dlsym(RTLD_DEFAULT,"CFStringGetTypeID");
    cf_keys_fn keys=(cf_keys_fn)dlsym(RTLD_DEFAULT,"CFDictionaryGetKeysAndValues");
    cf_array_at_fn array_at=(cf_array_at_fn)dlsym(RTLD_DEFAULT,"CFArrayGetValueAtIndex");
    cf_number_get_fn number=(cf_number_get_fn)dlsym(RTLD_DEFAULT,"CFNumberGetValue");
    cf_string_fn string=(cf_string_fn)dlsym(RTLD_DEFAULT,"CFStringGetCString");
    if (!params || !dict_count || !array_count || !type || !dict_type ||
        !array_type || !number_type || !string_type || !keys || !array_at ||
        !number || !string || type(params)!=dict_type()) return;
    long n=dict_count(params);
    if (n<0 || n>64) return;
    const void *names[64],*values[64],*resources=NULL;
    keys(params,names,values);
    for (long i=0;i<n;i++) {
        char key[32]={0};
        if (names[i] && type(names[i])==string_type() &&
            string(names[i],key,sizeof key,0x08000100) &&
            !strcmp(key,"resources") && values[i] &&
            type(values[i])==array_type()) resources=values[i];
    }
    if (!resources) return;
    long count=array_count(resources);
    if (count<0 || count>8) return;
    int screen=-1,audio=-1,screen_perm=-1;
    for (long i=0;i<count;i++) {
        const void *entry=array_at(resources,i);
        if (!entry || type(entry)!=dict_type()) continue;
        long m=dict_count(entry);
        if (m<0 || m>32) continue;
        const void *en[32],*ev[32],*id=NULL,*owner=NULL,*perm=NULL;
        keys(entry,en,ev);
        for (long j=0;j<m;j++) {
            char key[32]={0};
            if (!en[j] || type(en[j])!=string_type() ||
                !string(en[j],key,sizeof key,0x08000100)) continue;
            if (!strcmp(key,"resourceID")) id=ev[j];
            else if (!strcmp(key,"entity")) owner=ev[j];
            else if (!strcmp(key,"permanentEntity")) perm=ev[j];
        }
        int rid=public_mode_enum(id,1,type,number_type(),string_type(),
                                 number,string);
        int entity=public_mode_enum(owner,0,type,number_type(),
                                    string_type(),number,string);
        if (rid==1) {
            screen=entity;
            screen_perm=public_mode_enum(perm,0,type,number_type(),
                                         string_type(),number,string);
        } else if (rid==2) audio=entity;
    }
    char line[125];
    int size=snprintf(line,sizeof line,
        "GR86 AirPlay received mode shape resources=%ld screen_owner=%d audio_owner=%d screen_permanent=%d\n",
        count,screen,audio,screen_perm);
    if (size>0 && (size_t)size<sizeof line)
        probe_write(line,(size_t)size);
}

/* Stock AirPlay dispatches incoming POST /command through this six-argument
 * export. Observe only the known CFString command category and stock result;
 * never inspect its dictionary, phone identity or iAP payload. */
int32_t AirPlayReceiverSessionControl(void *session, int32_t flags,
                                     const void *command, const void *qualifier,
                                     const void *params, void *out)
{
    static platform_control_fn next;
    if (!next) next=(platform_control_fn)dlsym(
        RTLD_NEXT,"AirPlayReceiverSessionControl");
    if (!next) { errno=ENOSYS; return -1; }
    int before=errno;
    const char *kind=platform_command_kind(command);
    errno=before;
    int32_t result=next(session,flags,command,qualifier,params,out);
    int after=errno;
    if (!strcmp(kind,"modes_changed"))
        describe_received_modes(params);
    if (!strcmp(kind,"modes_changed") && result==0)
        native_screen_after_modes(session);
    char line[128];
    int size=snprintf(line,sizeof line,
        "GR86 AirPlay received command kind=%s result=%ld\n",kind,(long)result);
    if (size>0 && (size_t)size<sizeof line)
        probe_write(line,(size_t)size);
    errno=after;
    return result;
}

/* Observe stock receiver-to-phone commands without reading parameters or
 * printing any command string. The A14 export takes session, CFString
 * command, CFDictionary parameters and context in that order. */
int32_t AirPlayReceiverSessionSendCommand(void *session, const void *command,
                                          const void *parameters, void *context)
{
    static session_send_command_fn next;
    if (!next) next=(session_send_command_fn)dlsym(RTLD_NEXT,
                                       "AirPlayReceiverSessionSendCommand");
    if (!next) return -1;
    const char *kind=platform_command_kind(command);
    int32_t result=next(session,command,parameters,context);
    char line[128];
    int size=snprintf(line,sizeof line,
         "GR86 AirPlay sent command kind=%s result=%ld\n",kind,(long)result);
    if (size>0 && (size_t)size<sizeof line)
        probe_write(line,(size_t)size);
    return result;
}

/* Classify only known stream type numbers. No request values, IDs or keys
 * leave the process. This distinguishes a display SETUP from audio SETUP. */
static void describe_setup_request(const void *request, int ordinal)
{
    cf_count_fn dict_count=(cf_count_fn)dlsym(RTLD_DEFAULT,"CFDictionaryGetCount");
    cf_count_fn array_count=(cf_count_fn)dlsym(RTLD_DEFAULT,"CFArrayGetCount");
    cf_type_fn type=(cf_type_fn)dlsym(RTLD_DEFAULT,"CFGetTypeID");
    cf_type_id_fn dict_type=(cf_type_id_fn)dlsym(RTLD_DEFAULT,"CFDictionaryGetTypeID");
    cf_type_id_fn array_type=(cf_type_id_fn)dlsym(RTLD_DEFAULT,"CFArrayGetTypeID");
    cf_type_id_fn number_type=(cf_type_id_fn)dlsym(RTLD_DEFAULT,"CFNumberGetTypeID");
    cf_type_id_fn string_type=(cf_type_id_fn)dlsym(RTLD_DEFAULT,"CFStringGetTypeID");
    cf_keys_fn keys=(cf_keys_fn)dlsym(RTLD_DEFAULT,"CFDictionaryGetKeysAndValues");
    cf_string_fn string=(cf_string_fn)dlsym(RTLD_DEFAULT,"CFStringGetCString");
    cf_array_at_fn array_at=(cf_array_at_fn)dlsym(RTLD_DEFAULT,"CFArrayGetValueAtIndex");
    cf_number_get_fn get_number=(cf_number_get_fn)dlsym(RTLD_DEFAULT,"CFNumberGetValue");
    if (!request || !dict_count || !array_count || !type || !dict_type ||
        !array_type || !number_type || !string_type || !keys || !string ||
        !array_at || !get_number || type(request) != dict_type()) return;
    long n=dict_count(request);
    if (n<0 || n>64) return;
    const void *names[64], *values[64], *streams=NULL;
    int timing_port=0;
    keys(request,names,values);
    for (long i=0;i<n;i++) {
        char key[64]={0};
        if (!names[i] || type(names[i])!=string_type() ||
            !string(names[i],key,sizeof key,0x08000100)) continue;
        if (!strcmp(key,"streams") && values[i] &&
            type(values[i])==array_type()) streams=values[i];
        else if (!strcmp(key,"timingPort") && values[i] &&
                 type(values[i])==number_type()) {
            int64_t port=0;
            if (get_number(values[i],4,&port) && port>=1 && port<=65535)
                timing_port=(int)port;
        }
    }
    int count=0,audio_main=0,audio_alt=0,audio_other=0,video=0,other=0;
    if (streams) {
        long k=array_count(streams);
        if (k<0 || k>16) return;
        count=(int)k;
        for (long i=0;i<k;i++) {
            const void *entry=array_at(streams,i);
            if (!entry || type(entry)!=dict_type()) { other++; continue; }
            long m=dict_count(entry);
            if (m<0 || m>64) { other++; continue; }
            const void *en[64], *ev[64];
            keys(entry,en,ev);
            int64_t stream_type=0;
            for (long j=0;j<m;j++) {
                char field[64]={0};
                if (en[j] && type(en[j])==string_type() &&
                    string(en[j],field,sizeof field,0x08000100) &&
                    !strcmp(field,"type") && ev[j] &&
                    type(ev[j])==number_type())
                    get_number(ev[j],4,&stream_type);
            }
            if (stream_type==100) audio_main++;
            else if (stream_type==101) audio_alt++;
            else if (stream_type==102) audio_other++;
            else if (stream_type==110) video++;
            else other++;
        }
    }
    char line[224];
    int size=snprintf(line,sizeof line,
        "GR86 AirPlay SETUP request ordinal=%d timing_port=%d streams=%d audio100=%d audio101=%d audio102=%d video110=%d other=%d\n",
        ordinal,timing_port,count,audio_main,audio_alt,audio_other,video,other);
    if (size>0 && (size_t)size<sizeof line)
        probe_write(line,(size_t)size);
}

static int response_port(const void *value, cf_type_fn type,
                         unsigned long number_id, cf_number_get_fn get_number)
{
    int64_t port=0;
    if (!value || type(value) != number_id ||
        !get_number(value,4,&port) || port < 1 || port > 65535) return 0;
    return (int)port;
}

/* Inspect only fixed, allowlisted SETUP response keys. Unknown keys and all
 * values except bounded transport ports remain in process memory. No IP
 * addresses, identity data or phone-supplied strings are printed. */
static void describe_setup_response(void *response_slot)
{
    if (!response_slot) return;
    const void *dict=NULL;
    memcpy(&dict,response_slot,sizeof dict);
    if (!dict) return;
    cf_count_fn dict_count=(cf_count_fn)dlsym(RTLD_DEFAULT,"CFDictionaryGetCount");
    cf_count_fn array_count=(cf_count_fn)dlsym(RTLD_DEFAULT,"CFArrayGetCount");
    cf_type_fn type=(cf_type_fn)dlsym(RTLD_DEFAULT,"CFGetTypeID");
    cf_type_id_fn dict_type=(cf_type_id_fn)dlsym(RTLD_DEFAULT,"CFDictionaryGetTypeID");
    cf_type_id_fn array_type=(cf_type_id_fn)dlsym(RTLD_DEFAULT,"CFArrayGetTypeID");
    cf_type_id_fn number_type=(cf_type_id_fn)dlsym(RTLD_DEFAULT,"CFNumberGetTypeID");
    cf_type_id_fn string_type=(cf_type_id_fn)dlsym(RTLD_DEFAULT,"CFStringGetTypeID");
    cf_keys_fn keys=(cf_keys_fn)dlsym(RTLD_DEFAULT,"CFDictionaryGetKeysAndValues");
    cf_string_fn string=(cf_string_fn)dlsym(RTLD_DEFAULT,"CFStringGetCString");
    cf_array_at_fn array_at=(cf_array_at_fn)dlsym(RTLD_DEFAULT,"CFArrayGetValueAtIndex");
    cf_number_get_fn get_number=(cf_number_get_fn)dlsym(RTLD_DEFAULT,"CFNumberGetValue");
    if (!dict_count || !array_count || !type || !dict_type || !array_type ||
        !number_type || !string_type || !keys || !string || !array_at || !get_number ||
        type(dict) != dict_type()) return;
    long n=dict_count(dict);
    if (n < 0 || n > 64) return;
    const void *names[64], *values[64];
    keys(dict,names,values);
    int timing=0,event=0,streams=0,stream_count=0,data_ports[4]={0};
    unsigned long number_id=number_type();
    for (long i=0;i<n;i++) {
        char key[64]={0};
        if (!names[i] || type(names[i]) != string_type() ||
            !string(names[i],key,sizeof key,0x08000100)) continue;
        if (!strcmp(key,"timingPort"))
            timing=response_port(values[i],type,number_id,get_number);
        else if (!strcmp(key,"eventPort"))
            event=response_port(values[i],type,number_id,get_number);
        else if (!strcmp(key,"streams") && values[i] &&
                 type(values[i]) == array_type()) {
            streams=1;
            long count=array_count(values[i]);
            if (count < 0 || count > 4) continue;
            stream_count=(int)count;
            for (long j=0;j<count;j++) {
                const void *entry=array_at(values[i],j);
                if (!entry || type(entry) != dict_type()) continue;
                long m=dict_count(entry);
                if (m < 0 || m > 64) continue;
                const void *entry_names[64], *entry_values[64];
                keys(entry,entry_names,entry_values);
                for (long k=0;k<m;k++) {
                    char field[64]={0};
                    if (entry_names[k] && type(entry_names[k]) == string_type() &&
                        string(entry_names[k],field,sizeof field,0x08000100) &&
                        !strcmp(field,"dataPort")) {
                        data_ports[j]=response_port(entry_values[k],type,
                                                    number_id,get_number);
                    }
                }
            }
        }
    }
    char line[192];
    int size=snprintf(line,sizeof line,
        "GR86 AirPlay SETUP response shape timing_port=%d event_port=%d streams_array=%d stream_count=%d data_port_0=%d data_port_1=%d data_port_2=%d data_port_3=%d\n",
        timing,event,streams,stream_count,data_ports[0],data_ports[1],
        data_ports[2],data_ports[3]);
    if (size>0 && (size_t)size<sizeof line)
        probe_write(line,(size_t)size);
}

/* The stock receiver serializes its own /info and initial SETUP dictionaries.
 * Observe only counts needed to compare the complete receiver's display and
 * mode offer. Leave the dictionary and serialized bytes untouched. */
void *CFPropertyListCreateData(const void *allocator, const void *plist,
                               unsigned long format, unsigned long options,
                               void **error)
{
    static cf_plist_create_data_fn next;
    if (!next) next=(cf_plist_create_data_fn)dlsym(
        RTLD_NEXT,"CFPropertyListCreateData");
    if (!next) { errno=ENOSYS; return NULL; }
    int before=errno;
    int displays=-1,modes=-1,resources=-1,permanent=-1,enabled=-1;
    cf_count_fn dict_count=(cf_count_fn)dlsym(RTLD_DEFAULT,"CFDictionaryGetCount");
    cf_count_fn array_count=(cf_count_fn)dlsym(RTLD_DEFAULT,"CFArrayGetCount");
    cf_type_fn type=(cf_type_fn)dlsym(RTLD_DEFAULT,"CFGetTypeID");
    cf_type_id_fn dict_type=(cf_type_id_fn)dlsym(RTLD_DEFAULT,"CFDictionaryGetTypeID");
    cf_type_id_fn array_type=(cf_type_id_fn)dlsym(RTLD_DEFAULT,"CFArrayGetTypeID");
    cf_type_id_fn string_type=(cf_type_id_fn)dlsym(RTLD_DEFAULT,"CFStringGetTypeID");
    cf_keys_fn keys=(cf_keys_fn)dlsym(RTLD_DEFAULT,"CFDictionaryGetKeysAndValues");
    cf_string_fn string=(cf_string_fn)dlsym(RTLD_DEFAULT,"CFStringGetCString");
    if (plist && dict_count && array_count && type && dict_type &&
        array_type && string_type && keys && string && type(plist)==dict_type()) {
        long n=dict_count(plist);
        if (n>=0 && n<=64) {
            const void *names[64],*values[64];
            keys(plist,names,values);
            for (long i=0;i<n;i++) {
                char key[32]={0};
                if (!names[i] || type(names[i])!=string_type() ||
                    !string(names[i],key,sizeof key,0x08000100)) continue;
                if (!strcmp(key,"displays") && values[i] &&
                    type(values[i])==array_type())
                    displays=(int)array_count(values[i]);
                else if (!strcmp(key,"enabledFeatures") && values[i] &&
                         type(values[i])==array_type())
                    enabled=(int)array_count(values[i]);
                else if (!strcmp(key,"modes") && values[i] &&
                         type(values[i])==dict_type()) {
                    modes=1;
                    long m=dict_count(values[i]);
                    if (m<0 || m>64) continue;
                    const void *mn[64],*mv[64];
                    keys(values[i],mn,mv);
                    for (long j=0;j<m;j++) {
                        char subkey[32]={0};
                        if (!mn[j] || type(mn[j])!=string_type() ||
                            !string(mn[j],subkey,sizeof subkey,0x08000100) ||
                            !mv[j] || type(mv[j])!=array_type()) continue;
                        if (!strcmp(subkey,"resources"))
                            resources=(int)array_count(mv[j]);
                        else if (!strcmp(subkey,"initialPermanentEntity"))
                            permanent=(int)array_count(mv[j]);
                    }
                }
            }
        }
    }
    errno=before;
    void *result=next(allocator,plist,format,options,error);
    int after=errno;
    if ((displays>=0 && displays<=8) || (modes>=0 &&
         resources>=-1 && resources<=16 && permanent>=-1 && permanent<=16) ||
        (enabled>=0 && enabled<=32)) {
        char line[156];
        int size=snprintf(line,sizeof line,
            "GR86 AirPlay offer shape displays=%d modes=%d resources=%d permanent=%d enabled_features=%d serialized=%d\n",
            displays,modes,resources,permanent,enabled,result!=NULL);
        if (size>0 && (size_t)size<sizeof line)
            probe_write(line,(size_t)size);
    }
    errno=after;
    return result;
}

__attribute__((constructor)) static void gr86_airplay_probe_loaded(void)
{
    static const char message[]="GR86 AirPlay probe loaded=1\n";
    probe_write(message,sizeof message-1);
}

/* HTTPHeader_Parse receives the header buffer at the start of its object and
 * its byte count at +0x2000 in this exact A14 build. Only fixed method and
 * endpoint literals are compared; the buffer is never copied or printed. */
static const char *safe_request_kind(const unsigned char *p, size_t n)
{
    if (n >= 17 && !memcmp(p,"POST /pair-setup ",17)) return "pair-setup";
    if (n >= 18 && !memcmp(p,"POST /pair-verify ",18)) return "pair-verify";
    if (n >= 10 && !memcmp(p,"GET /info ",10)) return "info";
    if (n >= 17 && !memcmp(p,"POST /auth-setup ",17)) return "auth-setup";
    if (n >= 14 && !memcmp(p,"POST /command ",14)) return "command";
    if (n >= 15 && !memcmp(p,"POST /feedback ",15)) return "feedback";
    if (n >= 14 && !memcmp(p,"GET /feedback ",14)) return "feedback";
    if (n >= 6 && !memcmp(p,"SETUP ",6)) return "setup";
    if (n >= 7 && !memcmp(p,"RECORD ",7)) return "record";
    if (n >= 8 && !memcmp(p,"OPTIONS ",8)) return "options";
    if (n >= 9 && !memcmp(p,"TEARDOWN ",9)) return "teardown";
    if (n >= 6 && !memcmp(p,"FLUSH ",6)) return "flush";
    if (n >= 14 && !memcmp(p,"GET_PARAMETER ",14)) return "get-parameter";
    if (n >= 14 && !memcmp(p,"SET_PARAMETER ",14)) return "set-parameter";
    return "other";
}

#ifdef GR86_PROBE_SELFTEST
int main(void)
{
    static const unsigned char info[]="GET /info RTSP/1.0\r\n";
    static const unsigned char setup[]="SETUP rtsp://fixture RTSP/1.0\r\n";
    static const unsigned char command[]="POST /command RTSP/1.0\r\n";
    static const unsigned char feedback[]="POST /feedback RTSP/1.0\r\n";
    static const unsigned char teardown[]="TEARDOWN / RTSP/1.0\r\n";
    static const unsigned char unknown[]="GET /unlisted RTSP/1.0\r\n";
    if (strcmp(safe_request_kind(info,sizeof info-1),"info")) return 1;
    if (strcmp(safe_request_kind(setup,sizeof setup-1),"setup")) return 2;
    if (strcmp(safe_request_kind(command,sizeof command-1),"command")) return 5;
    if (strcmp(safe_request_kind(feedback,sizeof feedback-1),"feedback")) return 6;
    if (strcmp(safe_request_kind(teardown,sizeof teardown-1),"teardown")) return 7;
    if (strcmp(safe_request_kind(unknown,sizeof unknown-1),"other")) return 3;
    if (strcmp(safe_request_kind(unknown,2),"other")) return 4;
    return 0;
}
#endif

int32_t HTTPHeader_Parse(void *header)
{
    static header_parse_fn next;
    if (!next) next=(header_parse_fn)dlsym(RTLD_NEXT,"HTTPHeader_Parse");
    if (!next) {
        static const char message[]="GR86 AirPlay header parser next=missing\n";
        probe_write(message,sizeof message-1);
        errno=ENOSYS;
        return -1;
    }
    int32_t result=next(header);
    int saved=errno;
    if (header) {
        const unsigned char *bytes=(const unsigned char *)header;
        size_t length=0;
        memcpy(&length,bytes+0x2000,sizeof length);
        if (length <= 8191) {
            const char *kind=safe_request_kind(bytes,length);
            char line[96];
            int size=snprintf(line,sizeof line,
                              "GR86 AirPlay parsed request kind=%s result=%ld\n",
                              kind,(long)result);
            if (size>0 && (size_t)size<sizeof line)
                probe_write(line,(size_t)size);
        }
    }
    errno=saved;
    return result;
}

/* AirPlayReceiverServerControl calls this through PLT after pair verification.
 * This wrapper observes only whether the stock MFi exchange ran and its
 * integer status. No input, output or session state is inspected. */
int32_t MFiSAP_Exchange(void *session, const void *input, size_t input_length,
                        void **output, size_t *output_length, void *complete)
{
    static sap_exchange_fn next;
    if (!next) next=(sap_exchange_fn)dlsym(RTLD_NEXT,"MFiSAP_Exchange");
    if (!next) {
        static const char message[]="GR86 AirPlay MFiSAP next=missing\n";
        probe_write(message,sizeof message-1);
        errno=ENOSYS;
        return -1;
    }
    int before=errno;
    static const char entry[]="GR86 AirPlay MFiSAP entered=1\n";
    probe_write(entry,sizeof entry-1);
    errno=before;
    int32_t result=next(session,input,input_length,output,output_length,complete);
    int after=errno;
    char line[96];
    int size=snprintf(line,sizeof line,
                      "GR86 AirPlay MFiSAP result=%ld\n",(long)result);
    if (size>0 && (size_t)size<sizeof line)
        probe_write(line,(size_t)size);
    errno=after;
    return result;
}

/* The stock dispatcher calls this through PLT with RDX=status. Preserve the
 * exact protocol/reason pointers but log only a bounded numeric status. */
int32_t HTTPHeader_InitResponse(void *header, const char *protocol,
                                int32_t status, const char *reason)
{
    static response_init_fn next;
    if (!next) next=(response_init_fn)dlsym(RTLD_NEXT,"HTTPHeader_InitResponse");
    if (!next) {
        static const char message[]="GR86 AirPlay response initializer next=missing\n";
        probe_write(message,sizeof message-1);
        errno=ENOSYS;
        return -1;
    }
    int before=errno;
    errno=before;
    int32_t result=next(header,protocol,status,reason);
    int after=errno;
    if (status >= 100 && status <= 599) {
        char line[96];
        int size=snprintf(line,sizeof line,
                          "GR86 AirPlay response status=%ld init_result=%ld\n",
                          (long)status,(long)result);
        if (size>0 && (size_t)size<sizeof line)
            probe_write(line,(size_t)size);
    }
    errno=after;
    return result;
}

int32_t AirPlayReceiverSessionSetup(void *session, void *request, void *response)
{
    static setup_fn next;
    if (!next) next=(setup_fn)dlsym(RTLD_NEXT,"AirPlayReceiverSessionSetup");
    if (!next) {
        static const char message[]="GR86 AirPlay decrypted SETUP next=missing\n";
        probe_write(message,sizeof message-1);
        errno=ENOSYS;
        return -1;
    }
    int before=errno;
    int ordinal=atomic_fetch_add(&setup_calls,1)+1;
    static const char entry[]="GR86 AirPlay decrypted SETUP entered=1\n";
    probe_write(entry,sizeof entry-1);
    describe_setup_request(request,ordinal);
    atomic_store(&active_setup_tid,syscall(SYS_gettid));
    errno=before;
    int32_t result=next(session,request,response);
    int after=errno;
    atomic_store(&active_setup_tid,0);
    if (ordinal >= 2 && atomic_load(&timing_fd) >= 0) {
        char timing_line[160];
        int timing_size=snprintf(timing_line,sizeof timing_line,
            "GR86 AirPlay timing summary sends=%d send_ok=%d recvs=%d recv_ok=%d\n",
            atomic_load(&timing_send_calls),
            atomic_load(&timing_send_success),
            atomic_load(&timing_recv_calls),
            atomic_load(&timing_recv_success));
        if (timing_size>0 && (size_t)timing_size<sizeof timing_line)
            probe_write(timing_line,(size_t)timing_size);
    }
    if (result == 0) {
        describe_setup_response(response);
        atomic_store(&setup_response_tid,syscall(SYS_gettid));
    }
    char line[96];
    int size=snprintf(line,sizeof line,
                      "GR86 AirPlay decrypted SETUP result=%ld\n",(long)result);
    if (size>0 && (size_t)size<sizeof line) probe_write(line,(size_t)size);
    errno=after;
    return result;
}

int32_t AirPlayReceiverSessionScreen_Setup(void *screen, void *stream,
                                            int32_t rate)
{
    static screen_setup_fn next;
    if (!next) next=(screen_setup_fn)dlsym(RTLD_NEXT,
                                           "AirPlayReceiverSessionScreen_Setup");
    if (!next) { errno=ENOSYS; return -1; }
    int tracked=inside_setup();
    int before=errno;
    if (tracked) stage_marker("screen_setup","enter",0);
    errno=before;
    int32_t result=next(screen,stream,rate);
    int after=errno;
    if (tracked) stage_marker("screen_setup","return",result);
    errno=after;
    return result;
}

int32_t AirPlayReceiverSessionScreen_SetChaChaSecurityInfo(
    void *screen, const void *key, size_t key_length)
{
    static screen_security_fn next;
    if (!next) next=(screen_security_fn)dlsym(
        RTLD_NEXT,"AirPlayReceiverSessionScreen_SetChaChaSecurityInfo");
    if (!next) { errno=ENOSYS; return -1; }
    int tracked=inside_setup();
    int before=errno;
    if (tracked) stage_marker("video_security","enter",0);
    errno=before;
    int32_t result=next(screen,key,key_length);
    int after=errno;
    if (tracked) stage_marker("video_security","return",result);
    errno=after;
    return result;
}

int32_t ServerSocketOpen(int32_t family, int32_t socket_type,
                         int32_t protocol, int32_t preferred_port,
                         int32_t *actual_port, int32_t buffer_size,
                         int32_t *socket_out)
{
    static server_socket_fn next;
    if (!next) next=(server_socket_fn)dlsym(RTLD_NEXT,"ServerSocketOpen");
    if (!next) { errno=ENOSYS; return -1; }
    int tracked=inside_setup();
    const char *kind="other_socket";
    if (preferred_port == -6030 && socket_type == 1) kind="video_tcp";
    else if ((preferred_port == -6000 || preferred_port == -6003 ||
              preferred_port == -6011) && socket_type == 2)
        kind="audio_udp";
    else if (preferred_port == -5001 && socket_type == 1)
        kind="event_tcp";
    else if (preferred_port == -5020 && socket_type == 2)
        kind="keepalive_udp";
    int before=errno;
    if (tracked) stage_marker(kind,"enter",0);
    errno=before;
    int32_t result=next(family,socket_type,protocol,preferred_port,
                        actual_port,buffer_size,socket_out);
    int after=errno;
    if (tracked && preferred_port == -6030 && socket_type == 1 &&
        result == 0 && actual_port) {
        int port=0;
        memcpy(&port,actual_port,sizeof port);
        if (port>=1 && port<=65535) {
            char line[80];
            int size=snprintf(line,sizeof line,
                "GR86 AirPlay SETUP video_listener port=%d\n",port);
            if (size>0 && (size_t)size<sizeof line)
                probe_write(line,(size_t)size);
        }
    }
    if (preferred_port == -6020 && socket_type == 2 && result == 0 &&
        socket_out) {
        int fd=-1;
        memcpy(&fd,socket_out,sizeof fd);
        atomic_store(&timing_fd,fd);
        atomic_store(&timing_send_calls,0);
        atomic_store(&timing_send_success,0);
        atomic_store(&timing_recv_calls,0);
        atomic_store(&timing_recv_success,0);
    }
    if (tracked) stage_marker(kind,"return",result);
    errno=after;
    return result;
}

/* A14 copies the control peer sockaddr and substitutes the phone's timing
 * port. Report only its address category and numeric port, never IP bytes. */
int connect(int fd, const struct sockaddr *address, socklen_t length)
{
    static connect_fn next;
    if (!next) next=(connect_fn)dlsym(RTLD_NEXT,"connect");
    if (!next) { errno=ENOSYS; return -1; }
    int tracked=fd == atomic_load(&timing_fd) && inside_setup();
    const char *destination="invalid";
    int port=0;
    if (tracked && address && address->sa_family == AF_INET && length >= 8) {
        unsigned char bytes[8];
        memcpy(bytes,address,sizeof bytes);
        port=((int)bytes[2]<<8)|bytes[3];
        if (bytes[4]==192 && bytes[5]==0 && bytes[6]==2)
            destination="testnet_proxy";
        else if (bytes[4]==192 && bytes[5]==168 && bytes[6]==137)
            destination="hotspot_lan";
        else if (bytes[4]==127) destination="loopback";
        else if (bytes[4]==10 ||
                 (bytes[4]==172 && bytes[5]>=16 && bytes[5]<=31) ||
                 (bytes[4]==192 && bytes[5]==168))
            destination="private_other";
        else destination="other_ipv4";
    } else if (tracked && address && address->sa_family == AF_INET6 &&
               length >= 4) {
        unsigned char bytes[4];
        memcpy(bytes,address,sizeof bytes);
        port=((int)bytes[2]<<8)|bytes[3];
        destination="ipv6";
    }
    int before=errno;
    errno=before;
    int result=next(fd,address,length);
    int after=errno;
    if (tracked) {
        char line[144];
        int size=snprintf(line,sizeof line,
            "GR86 AirPlay timing connect destination=%s port=%d result=%d\n",
            destination,port>=1 && port<=65535 ? port : 0,result);
        if (size>0 && (size_t)size<sizeof line)
            probe_write(line,(size_t)size);
    }
    errno=after;
    return result;
}

ssize_t send(int fd, const void *data, size_t length, int flags)
{
    static send_fn next;
    if (!next) next=(send_fn)dlsym(RTLD_NEXT,"send");
    if (!next) { errno=ENOSYS; return -1; }
    int tracked=fd == atomic_load(&timing_fd) && inside_setup();
    if (tracked) atomic_fetch_add(&timing_send_calls,1);
    ssize_t result=next(fd,data,length,flags);
    int after=errno;
    if (tracked && result>0) atomic_fetch_add(&timing_send_success,1);
    errno=after;
    return result;
}

ssize_t sendto(int fd, const void *data, size_t length, int flags,
               const struct sockaddr *address, socklen_t address_length)
{
    static sendto_fn next;
    if (!next) next=(sendto_fn)dlsym(RTLD_NEXT,"sendto");
    if (!next) { errno=ENOSYS; return -1; }
    int tracked=fd == atomic_load(&timing_fd) && inside_setup();
    if (tracked) atomic_fetch_add(&timing_send_calls,1);
    ssize_t result=next(fd,data,length,flags,address,address_length);
    int after=errno;
    if (tracked && result>0) atomic_fetch_add(&timing_send_success,1);
    errno=after;
    return result;
}

ssize_t recvmsg(int fd, struct msghdr *message, int flags)
{
    static recvmsg_fn next;
    if (!next) next=(recvmsg_fn)dlsym(RTLD_NEXT,"recvmsg");
    if (!next) { errno=ENOSYS; return -1; }
    int tracked=fd == atomic_load(&timing_fd) && inside_setup();
    if (tracked) atomic_fetch_add(&timing_recv_calls,1);
    ssize_t result=next(fd,message,flags);
    int after=errno;
    if (tracked && result>0) atomic_fetch_add(&timing_recv_success,1);
    errno=after;
    return result;
}

int32_t AirPlayReceiverSessionPlatformControl(void *session, int32_t flags,
                                               const void *command,
                                               const void *qualifier,
                                               const void *params,void *out)
{
    static platform_control_fn next;
    if (!next) next=(platform_control_fn)dlsym(
        RTLD_NEXT,"AirPlayReceiverSessionPlatformControl");
    if (!next) { errno=ENOSYS; return -1; }
    int tracked=inside_setup();
    int before=errno;
    const char *kind=tracked ? platform_command_kind(command) : NULL;
    if (tracked) stage_marker(kind,"enter",0);
    errno=before;
    int32_t result=next(session,flags,command,qualifier,params,out);
    int after=errno;
    if (tracked) stage_marker(kind,"return",result);
    errno=after;
    return result;
}

int32_t AudioStreamPrepare(void *stream)
{
    static audio_stream_fn next;
    if (!next) next=(audio_stream_fn)dlsym(RTLD_NEXT,"AudioStreamPrepare");
    if (!next) { errno=ENOSYS; return -1; }
    int tracked=inside_setup();
    int before=errno;
    if (tracked) stage_marker("audio_prepare","enter",0);
    errno=before;
    int32_t result=next(stream);
    int after=errno;
    if (tracked) stage_marker("audio_prepare","return",result);
    errno=after;
    return result;
}

int32_t AudioStreamStart(void *stream)
{
    static audio_stream_fn next;
    if (!next) next=(audio_stream_fn)dlsym(RTLD_NEXT,"AudioStreamStart");
    if (!next) { errno=ENOSYS; return -1; }
    int tracked=inside_setup();
    int before=errno;
    if (tracked) stage_marker("audio_start","enter",0);
    errno=before;
    int32_t result=next(stream);
    int after=errno;
    if (tracked) stage_marker("audio_start","return",result);
    errno=after;
    return result;
}

int32_t HTTPConnectionSendResponse(void *connection)
{
    static response_send_fn next;
    if (!next) next=(response_send_fn)dlsym(RTLD_NEXT,"HTTPConnectionSendResponse");
    if (!next) {
        static const char message[]="GR86 AirPlay response sender next=missing\n";
        probe_write(message,sizeof message-1);
        errno=ENOSYS;
        return -1;
    }
    long expected_tid=syscall(SYS_gettid);
    int track=connection && atomic_compare_exchange_strong(
        &setup_response_tid,&expected_tid,0);
    void *queued=NULL;
    if (track) {
        memcpy(&queued,(const unsigned char *)connection+0x128,sizeof queued);
        if (queued) atomic_store(&setup_message_pending,queued);
    }
    int32_t result=next(connection);
    int after=errno;
    if (track) {
        if (result != 0) atomic_store(&setup_message_pending,NULL);
        char line[96];
        int size=snprintf(line,sizeof line,
                          "GR86 AirPlay SETUP response queued=%d result=%ld\n",
                          queued != NULL && result == 0,(long)result);
        if (size>0 && (size_t)size<sizeof line)
            probe_write(line,(size_t)size);
    }
    errno=after;
    return result;
}

int32_t HTTPMessageWriteMessage(void *message, void *writer, void *context)
{
    static message_write_fn next;
    if (!next) next=(message_write_fn)dlsym(RTLD_NEXT,"HTTPMessageWriteMessage");
    if (!next) {
        static const char missing[]="GR86 AirPlay message writer next=missing\n";
        probe_write(missing,sizeof missing-1);
        errno=ENOSYS;
        return -1;
    }
    int tracked=message && message == atomic_load(&setup_message_pending);
    int32_t result=next(message,writer,context);
    int after=errno;
    if (tracked && result == 0) {
        void *expected=message;
        if (atomic_compare_exchange_strong(&setup_message_pending,&expected,NULL)) {
            char line[96];
            int size=snprintf(line,sizeof line,
                              "GR86 AirPlay SETUP response written=%d result=%ld\n",
                              result == 0,(long)result);
            if (size>0 && (size_t)size<sizeof line)
                probe_write(line,(size_t)size);
        }
    }
    errno=after;
    return result;
}

int32_t AirPlayReceiverSessionStart(void *session, void *options)
{
    static start_fn next;
    if (!next) next=(start_fn)dlsym(RTLD_NEXT,"AirPlayReceiverSessionStart");
    if (!next) {
        static const char message[]="GR86 AirPlay decrypted START next=missing\n";
        probe_write(message,sizeof message-1);
        errno=ENOSYS;
        return -1;
    }
    int before=errno;
    static const char entry[]="GR86 AirPlay decrypted START entered=1\n";
    probe_write(entry,sizeof entry-1);
    errno=before;
    int32_t result=next(session,options);
    int after=errno;
    char line[96];
    int size=snprintf(line,sizeof line,
                      "GR86 AirPlay decrypted START result=%ld\n",(long)result);
    if (size>0 && (size_t)size<sizeof line) probe_write(line,(size_t)size);
    errno=after;
    return result;
}
