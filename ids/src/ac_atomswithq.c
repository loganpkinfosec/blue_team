#include <stdio.h>
#include <sys/mman.h>
#include <string.h>
#include <stdlib.h>
#include <stdbool.h>


#define MAX_RULE_LEN 1024
#define MAX_NUMBER_OF_UTF8_CHARS 256
#define QUESTION_MARK_HEX 0x3F   // wildcard byte, same as ids.c

typedef struct {
    unsigned char* pointer;
    short len;
}
rule_entry;   // same as ids.c

typedef struct ac_node{
    bool end_of_word;            // an ATOM ends here (not necessarily a whole rule)
    int index;                   // first rule whose atom ends here, -1 if none
    struct ac_node* child[MAX_NUMBER_OF_UTF8_CHARS];
    struct ac_node* failure;
} ac_node;

// CHANGE: per-rule atom info, indexed by rule number
int* atom_off;        // where the atom starts inside the rule  # AT what point does the longest continuous string IE anchor without a ?? appear?
int* atom_len;        // atom length, 0 = rule is all wildcards # Len of the longest contuinous str
int* next_same_atom;  // next rule with the identical atom, -1 = end of list

void my_zerofill(void* pdst, int len){
    unsigned char* dst = (unsigned char*)pdst;
         while (len--){
        *dst = 0x00;
        dst++;
    }
}

struct ac_node* create_node(){

    struct ac_node* new_node = (struct ac_node*)mmap(NULL, sizeof(ac_node), PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

    new_node->end_of_word = false;
    new_node->index = -1;

    my_zerofill(new_node->child, sizeof(new_node->child)); // CHANGE: 256 pointers, not 256 bytes (mmap zeroes it anyway)

    return new_node;

}

// copied from ids.c: 1 if `rule` matches `data` at this exact spot ('?' in a rule matches any byte)
int rule_matches_here(unsigned char* data, unsigned char* rule, short rule_len){
    for (int b = 0x00; b < rule_len; b++){
        if (rule[b] != QUESTION_MARK_HEX && data[b] != rule[b]){
            return 0;
        }
    }
    return 1;
}

// CHANGE: new. The atom is the longest run of bytes with no wildcard in it.
void find_atom(rule_entry* rule, int* off, int* len){
    int run = 0x00;
    *off = 0x00;
    *len = 0x00;
    for (int b = 0x00; b < rule->len; b++){
        run = (rule->pointer[b] != QUESTION_MARK_HEX) ? run + 1 : 0x00;
        if (run > *len){
            *len = run;
            *off = b - run + 1;
        }
    }
}

// CHANGE: inserts `len` bytes instead of stopping at 0x00 (hex rules contain 0x00 bytes,
// and an atom is a slice of a rule, not its own string), and keeps a list of rules per node
void insert_node(ac_node* root_node, unsigned char* atom, int len, int index){

    struct ac_node* current_node = root_node;

    for (int z = 0x00; z < len; z++){
        if (!current_node->child[atom[z]]){
            current_node->child[atom[z]] = create_node();
        }
        current_node = current_node->child[atom[z]];
    }

    current_node->end_of_word = true;
    next_same_atom[index] = current_node->index;   // two rules can share an atom: chain them
    current_node->index = index;
}

void build_failure_links(struct ac_node* root_node){   // unchanged
    int queue_capacity, queue_size, front, rear;
    struct ac_node** queue;

    queue_capacity = 10;
    queue_size = 0x00;
    front = 0x00;
    rear = 0x00;

    queue = (ac_node **)malloc(queue_capacity * sizeof(ac_node*));

    queue[rear] = root_node;
    rear++, queue_size++;

    while (front < rear){
        struct ac_node* current_node = queue[front];
        front++;

        for (int i = 0x00; i < 256; i++){
            struct ac_node* child_node = current_node->child[i];
            if (child_node && current_node == root_node){
                child_node->failure = root_node;
            }
            else if (child_node){
                struct ac_node* failure_node = current_node->failure;

                while (failure_node && !failure_node->child[i]){
                    failure_node = failure_node->failure;
                }

                if (failure_node){
                    child_node->failure = failure_node->child[i];
                }
                else{
                    child_node->failure = root_node;
                }
            }

            if (child_node){
                if (queue_size == queue_capacity){
                    queue_capacity *= 0x02;
                    queue = (struct ac_node **)realloc(queue, queue_capacity * sizeof(ac_node *));
                }
                queue[rear] = child_node;
                rear++, queue_size++;
            }
        }
    }
    free(queue);
}

// CHANGE: takes rule_entry (pointer + len) and inserts each rule's atom, not the whole rule
struct ac_node* create_tree(rule_entry* rules, int number_of_rules){
    struct ac_node* root_node = create_node();

    atom_off = malloc(number_of_rules * sizeof(int));
    atom_len = malloc(number_of_rules * sizeof(int));
    next_same_atom = malloc(number_of_rules * sizeof(int));

    for (int index = 0x00; index < number_of_rules; index++){
        find_atom(&rules[index], &atom_off[index], &atom_len[index]);
        next_same_atom[index] = -1;
        if (atom_len[index] > 0x00){   // an all-wildcard rule has no atom: handle those separately
            insert_node(root_node, rules[index].pointer + atom_off[index], atom_len[index], index);
        }
    }

    build_failure_links(root_node);
    return root_node;
}

// CHANGE: an atom hit is only a candidate. Work out where the whole rule would start,
// then confirm it with rule_matches_here(). `found` holds at most `max_found` rule numbers.
int search(struct ac_node* root_node, rule_entry* rules, unsigned char* data, int data_len, int* found, int max_found){
    int num_matches = 0x00;
    struct ac_node* current_node = root_node;
    for (int i = 0x00; i < data_len; i++){

        while(current_node && !current_node->child[data[i]]){
            current_node = current_node->failure;
        }

        if (current_node){
            current_node = current_node->child[data[i]];
        }
        else {
            current_node = root_node;
        }

        // CHANGE: walk the WHOLE failure chain; a state that ends nothing can still have a suffix that does
        for (struct ac_node* tmp_node = current_node; tmp_node && tmp_node != root_node; tmp_node = tmp_node->failure){
            if (!tmp_node->end_of_word){ continue; }

            for (int r = tmp_node->index; r >= 0; r = next_same_atom[r]){   // every rule with this atom
                int start = i + 1 - atom_len[r] - atom_off[r];                // atom ended at i
                if (start < 0 || start + rules[r].len > data_len){ continue; }   // rule would hang off the data
                if (rule_matches_here(data + start, rules[r].pointer, rules[r].len)){
                    if (num_matches < max_found){ found[num_matches] = r; }
                    num_matches++;
                }
            }
        }
    }
    return num_matches < max_found ? num_matches : max_found;
}

int main(){
    unsigned char* strs[] = {"he", "she", "his", "l?ao", "h"};
    int number_of_rules = sizeof(strs) / sizeof(unsigned char*);

    // the IDS hands you rule_entry (pointer + len), so build those here too
    rule_entry rules[sizeof(strs) / sizeof(unsigned char*)];
    for (int r = 0x00; r < number_of_rules; r++){
        rules[r].pointer = strs[r];
        rules[r].len = strlen((char*)strs[r]);
    }

    printf("Rule Number: %d\n", number_of_rules);
    struct ac_node* root_node = create_tree(rules, number_of_rules);
    for (int r = 0x00; r < number_of_rules; r++){
        printf("  rule %-5s atom \"%.*s\" at offset %d\n", strs[r], atom_len[r], rules[r].pointer + atom_off[r], atom_off[r]);
    }

    unsigned char example_str[] = "hello,thisisstlmaorlma";
    int found[64];
    int matches = search(root_node, rules, example_str, sizeof(example_str) - 1, found, 64);
    for (int x = 0x00; x < matches; x++){
        printf("rule: %s FOUND!\n", strs[found[x]]);
    }
}
