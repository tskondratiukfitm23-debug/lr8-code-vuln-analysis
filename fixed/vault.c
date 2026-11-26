/*
 * vault.c — навчальний консольний «сейф нотаток» (ЛР №8).
 * ВИПРАВЛЕНА версія: усунено вразливості V1–V16, знайдені під час
 * статичного (gcc, gcc -fanalyzer, cppcheck, clang scan-build, flawfinder)
 * та динамічного (Valgrind, ASan/UBSan) аналізу. Кожне виправлення
 * позначено коментарем FIX-Vn.
 */
#include <ctype.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#define MAX_NOTES   8
#define MAX_RECORDS 100000u                  /* FIX-V8: верхня межа кількості записів */
#define NAME_LEN    16

struct record {
    int  id;
    int  score;
    char tag[4];
};

typedef struct {
    char  name[NAME_LEN];
    int   is_admin;
    char *notes[MAX_NOTES];
    int   n_notes;
} session_t;

static void cmd_user(session_t *s, const char *arg)
{
    size_t len = strnlen(arg, NAME_LEN);
    if (len >= NAME_LEN) {                   /* FIX-V1: контроль довжини замість strcpy */
        puts("user: name too long (max 15)");
        return;
    }
    memcpy(s->name, arg, len);
    s->name[len] = '\0';
    printf("user set: %s\n", s->name);
}

static void cmd_echo(const char *msg)
{
    printf("echo: %.200s\n", msg);           /* FIX-V2/V3: літеральний формат, обмеження */
}

static void cmd_note(session_t *s, const char *text)
{
    if (s->n_notes >= MAX_NOTES) {
        puts("notes: full");
        return;
    }
    char *p = strdup(text);                  /* FIX-V4: strdup виділяє len + 1 */
    if (!p) {
        puts("notes: out of memory");
        return;
    }
    s->notes[s->n_notes++] = p;
    printf("note #%d saved\n", s->n_notes - 1);
}

static void cmd_list(const session_t *s)
{
    for (int i = 0; i < s->n_notes; i++)
        printf("[%d] %s\n", i, s->notes[i]);
}

static void cmd_del(session_t *s, int idx)
{
    if (idx < 0 || idx >= s->n_notes) {
        puts("del: no such note");
        return;
    }
    free(s->notes[idx]);
    /* FIX-V5/V6: зсуваємо масив, висячих вказівників не лишається */
    for (int i = idx; i < s->n_notes - 1; i++)
        s->notes[i] = s->notes[i + 1];
    s->notes[--s->n_notes] = NULL;
    printf("note #%d deleted\n", idx);
}

static int cmd_load(const char *path)
{
    FILE *f = fopen(path, "rb");
    if (!f) {
        perror("load");
        return -1;
    }
    uint32_t n = 0;
    struct record *r = NULL;
    int rc = -1;

    if (fread(&n, sizeof n, 1, f) != 1) {    /* FIX-V7: єдиний шлях виходу з fclose */
        puts("load: bad header");
        goto out;
    }
    if (n == 0 || n > MAX_RECORDS) {         /* FIX-V8: перевірка до множення */
        printf("load: invalid record count %u\n", n);
        goto out;
    }
    r = calloc(n, sizeof *r);                /* FIX-V8: calloc перевіряє переповнення */
    if (!r) {
        puts("load: out of memory");
        goto out;
    }
    uint32_t loaded = 0;
    while (loaded < n && fread(&r[loaded], sizeof *r, 1, f) == 1)  /* FIX-V9: < n */
        loaded++;

    long total = 0;                          /* FIX-V11: ініціалізація */
    for (uint32_t i = 0; i < loaded; i++)
        total += r[i].score;
    printf("loaded %u of %u records, total score=%ld\n", loaded, n, total);
    if (loaded)
        printf("last record: id=%d tag=%.4s\n", r[loaded - 1].id, r[loaded - 1].tag);
    rc = 0;
out:
    free(r);                                 /* FIX-V12 */
    fclose(f);
    return rc;
}

static int valid_hostname(const char *h)
{
    size_t len = strnlen(h, 254);
    if (len == 0 || len > 253)
        return 0;
    for (size_t i = 0; i < len; i++)
        if (!isalnum((unsigned char)h[i]) && h[i] != '.' && h[i] != '-')
            return 0;
    return h[0] != '-';
}

static void cmd_ping(const char *host)
{
    if (!valid_hostname(host)) {             /* FIX-V13: білий список символів */
        puts("ping: invalid host name");
        return;
    }
    pid_t pid = fork();                      /* FIX-V13: без оболонки (execv) */
    if (pid == 0) {
        char *const argv[] = {"getent", "hosts", (char *)host, NULL};
        execv("/usr/bin/getent", argv);
        _exit(127);
    }
    if (pid > 0)
        waitpid(pid, NULL, 0);
}

static void cmd_token(void)
{
    unsigned char b[16];
    if (getrandom(b, sizeof b, 0) != (ssize_t)sizeof b) {  /* FIX-V14: CSPRNG ядра */
        puts("token: entropy error");
        return;
    }
    printf("token: ");
    for (size_t i = 0; i < sizeof b; i++)
        printf("%02x", b[i]);
    putchar('\n');
}

/* FIX-V15: порівняння за сталий час */
static int ct_equal(const char *a, const char *b)
{
    size_t la = strlen(a), lb = strlen(b);
    unsigned char diff = (unsigned char)(la != lb);
    for (size_t i = 0; i < la && i < lb; i++)
        diff |= (unsigned char)(a[i] ^ b[i]);
    return diff == 0;
}

static void cmd_login(session_t *s, const char *pass)
{
    const char *expected = getenv("VAULT_ADMIN_PASSWORD");  /* FIX-V10: секрет поза кодом */
    int ok = 0;                                             /* FIX-V15: явна ініціалізація */
    if (expected && expected[0] && ct_equal(pass, expected))
        ok = 1;
    if (ok) {
        s->is_admin = 1;
        puts("login: admin mode");
    } else {
        puts("login: denied");
    }
}

static void cmd_secret(const session_t *s)
{
    if (s->is_admin)
        puts("secret: FLAG{lr8-demo-secret}");
    else
        puts("secret: access denied");
}

static int parse_index(const char *arg)
{
    char *end = NULL;
    errno = 0;
    long v = strtol(arg, &end, 10);
    if (errno || end == arg || *end != '\0' || v < 0 || v >= MAX_NOTES)
        return -1;
    return (int)v;
}

int main(void)
{
    session_t s = {0};
    char line[256];

    setvbuf(stdout, NULL, _IONBF, 0);
    while (fgets(line, sizeof line, stdin)) {
        line[strcspn(line, "\n")] = '\0';
        char *arg = strchr(line, ' ');
        if (arg)
            *arg++ = '\0';
        else
            arg = "";

        if (!strcmp(line, "user"))        cmd_user(&s, arg);
        else if (!strcmp(line, "echo"))   cmd_echo(arg);
        else if (!strcmp(line, "note"))   cmd_note(&s, arg);
        else if (!strcmp(line, "list"))   cmd_list(&s);
        else if (!strcmp(line, "del"))    cmd_del(&s, parse_index(arg));
        else if (!strcmp(line, "load"))   cmd_load(arg);
        else if (!strcmp(line, "ping"))   cmd_ping(arg);
        else if (!strcmp(line, "token"))  cmd_token();
        else if (!strcmp(line, "login"))  cmd_login(&s, arg);
        else if (!strcmp(line, "secret")) cmd_secret(&s);
        else if (!strcmp(line, "quit"))   break;
        else if (line[0])                 printf("unknown command: %s\n", line);
    }
    for (int i = 0; i < s.n_notes; i++)      /* FIX-V16: звільнення ресурсів */
        free(s.notes[i]);
    return 0;
}
