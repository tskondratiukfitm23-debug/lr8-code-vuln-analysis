/*
 * vault.c — навчальний консольний «сейф нотаток» (ЛР №8).
 * УВАГА: це НАВМИСНО ВРАЗЛИВА версія для демонстрації статичного
 * та динамічного аналізу. Не використовувати у реальних системах.
 *
 * Команди (по одній на рядок, зі stdin):
 *   user <name>      встановити ім'я користувача
 *   echo <text>      повторити текст
 *   note <text>      додати нотатку
 *   list             показати нотатки
 *   del <n>          видалити нотатку
 *   load <file>      завантажити бінарний файл записів
 *   ping <host>      перевірити ім'я хоста
 *   token            видати сесійний токен
 *   login <pass>     увійти як адміністратор
 *   secret           показати секрет (лише адміністратор)
 *   quit             вихід
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define MAX_NOTES 8
#define ADMIN_PASSWORD "admin123"            /* V10: CWE-798 жорстко заданий пароль */

struct record {
    int  id;
    int  score;
    char tag[4];
};

typedef struct {
    char  name[16];
    int   is_admin;
    char *notes[MAX_NOTES];
    int   n_notes;
} session_t;

static void cmd_user(session_t *s, const char *arg)
{
    strcpy(s->name, arg);                    /* V1: CWE-120 переповнення name -> is_admin */
    printf("user set: %s\n", s->name);
}

static void cmd_echo(const char *msg)
{
    char buf[32];
    sprintf(buf, "echo: %s\n", msg);         /* V2: CWE-121 переповнення стекового буфера */
    printf(buf);                             /* V3: CWE-134 неконтрольований форматний рядок */
}

static void cmd_note(session_t *s, const char *text)
{
    if (s->n_notes >= MAX_NOTES) {
        puts("notes: full");
        return;
    }
    char *p = malloc(strlen(text));          /* V4: CWE-131 немає місця для '\0' */
    strcpy(p, text);                         /*     -> CWE-122 переповнення купи   */
    s->notes[s->n_notes++] = p;
    printf("note #%d saved\n", s->n_notes - 1);
}

static void cmd_list(const session_t *s)
{
    for (int i = 0; i < s->n_notes; i++)
        printf("[%d] %s\n", i, s->notes[i]); /* V5: CWE-416 читання звільненої пам'яті */
}

static void cmd_del(session_t *s, int idx)
{
    if (idx < 0 || idx >= s->n_notes)
        return;
    free(s->notes[idx]);                     /* V5/V6: висячий вказівник, CWE-415 double free */
    printf("note #%d deleted\n", idx);
}

static int cmd_load(const char *path)
{
    FILE *f = fopen(path, "rb");
    if (!f) {
        perror("load");
        return -1;
    }
    unsigned int n;
    if (fread(&n, sizeof n, 1, f) != 1)
        return -1;                           /* V7: CWE-775 витік дескриптора FILE */

    unsigned int bytes = n * (unsigned int)sizeof(struct record);  /* V8: CWE-190 */
    struct record *r = malloc(bytes);
    unsigned int loaded = 0;
    for (unsigned int i = 0; i <= n; i++) {  /* V9: CWE-193 помилка на одиницю */
        if (fread(&r[i], sizeof *r, 1, f) != 1)
            break;
        loaded++;
    }
    long total;                              /* V11: CWE-457 неініціалізована змінна */
    for (unsigned int i = 0; i < loaded; i++)
        total += r[i].score;
    printf("loaded %u of %u records, total score=%ld\n", loaded, n, total);
    fclose(f);
    return 0;                                /* V12: CWE-401 витік пам'яті r */
}

static void cmd_ping(const char *host)
{
    char cmd[128];
    snprintf(cmd, sizeof cmd, "getent hosts %s", host);
    system(cmd);                             /* V13: CWE-78 ін'єкція команд ОС */
}

static void cmd_token(void)
{
    srand((unsigned)time(NULL));             /* V14: CWE-338 передбачуваний ГПВЧ */
    printf("token: %08x%08x\n", rand(), rand());
}

static void cmd_login(session_t *s, const char *pass)
{
    int ok;                                  /* V15: CWE-457 -> обхід автентифікації */
    if (strcmp(pass, ADMIN_PASSWORD) == 0)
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
        else if (!strcmp(line, "del"))    cmd_del(&s, atoi(arg));
        else if (!strcmp(line, "load"))   cmd_load(arg);
        else if (!strcmp(line, "ping"))   cmd_ping(arg);
        else if (!strcmp(line, "token"))  cmd_token();
        else if (!strcmp(line, "login"))  cmd_login(&s, arg);
        else if (!strcmp(line, "secret")) cmd_secret(&s);
        else if (!strcmp(line, "quit"))   break;
        else if (line[0])                 printf("unknown command: %s\n", line);
    }
    return 0;                                /* V16: CWE-401 нотатки не звільняються */
}
