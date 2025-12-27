// gcc chal.c -Wl,-rpath,. -Wl,--dynamic-linker,./ld-linux-x86-64.so.2 -o chal

#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <string.h>

#define MAX_NOTES 256

unsigned char *notes[MAX_NOTES];
size_t note_sizes[MAX_NOTES];

void init() {
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stdin, NULL, _IONBF, 0);
    setvbuf(stderr, NULL, _IONBF, 0);
}

void read_exact(int fd, char *buf, size_t len) {
    size_t total_read = 0;
    while (total_read < len) {
        ssize_t n = read(fd, buf + total_read, len - total_read);
        if (n <= 0) {
            break; 
        }
        total_read += n;
    }
}

void print_menu() {
    printf("--- NOTEPAD ---\n");
    printf("1. Create Note\n");
    printf("2. Update Note\n");
    printf("3. Delete Note\n");
    printf("4. Exit\n");
    printf("> ");
}

void create_note() {
    int idx;
    size_t size;

    printf("Index: ");
    if (scanf("%d", &idx) != 1) return;

    if (idx < 0 || idx >= MAX_NOTES || notes[idx] != NULL) {
        printf("Invalid index or note already exists.\n");
        return;
    }

    printf("Size: ");
    if (scanf("%lu", &size) != 1) return;
    if (size >= 0x20000) {
        printf("Note too big!\n");
        return;
    }
    notes[idx] = malloc(size);
    if (!notes[idx]) {
        printf("Allocation failed!\n");
        return;
    }

    note_sizes[idx] = size;
    printf("Note created.\n");
}

void update_note() {
    int idx;
    size_t offset, length;

    printf("Index: ");
    if (scanf("%d", &idx) != 1) return;

    if (idx < 0 || idx >= MAX_NOTES || notes[idx] == NULL) {
        printf("Note not found.\n");
        return;
    }

    printf("Offset: ");
    scanf("%lu", &offset);
    printf("Length to write: ");
    scanf("%lu", &length);

    if (offset + length > note_sizes[idx]) {
        printf("Out of bounds!\n");
        return;
    }

    printf("Content: ");
    read_exact(0, notes[idx] + offset, length);
    notes[idx][offset + length] = '\0';
    
    printf("Update complete.\n");
}

void delete_note() {
    int idx;
    printf("Index: ");
    if (scanf("%d", &idx) != 1) return;

    if (idx < 0 || idx >= MAX_NOTES || notes[idx] == NULL) {
        printf("Invalid index.\n");
        return;
    }

    free(notes[idx]);
    notes[idx] = NULL;
    note_sizes[idx] = 0;
    printf("Note deleted.\n");
}

int main() {
    init();
    int choice;

    while (1) {
        print_menu();
        if (scanf("%d", &choice) <= 0) break;

        switch (choice) {
            case 1:
                create_note();
                break;
            case 2:
                update_note();
                break;
            case 3:
                delete_note();
                break;
            case 4:
                exit(0);
            default:
                printf("Invalid choice.\n");
        }
    }
    return 0;
}