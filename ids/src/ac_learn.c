#include <stdio.h>
#include <sys/mman.h>
#include <string.h>
#include <stdlib.h>
#include <stdbool.h>


#define MAX_RULE_LEN 1024
#define MAX_NUMBER_OF_UTF8_CHARS 256

typedef struct { 
	unsigned char* pointer; 
	short len; 
} rule_entry;   // same as ids.c

typedef struct ac_node{ 
    bool end_of_word;
	unsigned char* pbytes;
	int index;	
	struct ac_node* child[MAX_NUMBER_OF_UTF8_CHARS];
	struct ac_node* failure; 
} ac_node;

typedef struct atom{
	short atom_offset
	short atom_len;
	unsigned char* atom_bytes;
} atom;

void my_zerofill(void* pdst, int len){
	unsigned char* dst = (unsigned char*)pdst; 
     	while (len--){
		*dst = 0x00;
		dst++;
	}
}

struct ac_node* create_node(){

	struct ac_node* new_node = (struct ac_node*)mmap(NULL, sizeof(ac_node), PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	
	new_node->end_of_word = false; // is this a suffix/anchor? IE does the pattern end here? 
	new_node->index = -1; // order of which the FULL words IE anchors/suffixes/end_of_words are inserted
	
	my_zerofill(new_node->child, 256);
	
	return new_node;

}

//struct atom* create_atom(){
//	struct 
//}
//
//void identify_atom_from_rule(){
//	// I could either identify the atoms string value && len of atom
//	// Or I could identify the starting offset of the atom && len of atom
//
//
//}

void insert_node(ac_node* root_node, unsigned char* rule, int index){
	
	struct ac_node* current_node = root_node;

	for (int z = 0x00; rule[z]; z++){
		if (!current_node->child[rule[z]]){
			current_node->child[rule[z]] = create_node();
		}
		current_node = current_node->child[rule[z]];
	}

	current_node->end_of_word = true;
	current_node->index = index;
} 

void build_failure_links(struct ac_node* root_node){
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

struct ac_node* create_tree(unsigned char** rulesets, int number_of_rules){
	struct ac_node* root_node;
	int max_rule_len; 

	max_rule_len = 0x00;
	root_node = create_node();

	for (int index = 0x00; index < number_of_rules; index++){
		int rule_len = strlen(rulesets[index]);
		
		if (rule_len > max_rule_len){
			max_rule_len = rule_len;
		}

		insert_node(root_node, rulesets[index], index);
	}

	build_failure_links(root_node);
	return root_node;
}

int search(struct ac_node* root_node, unsigned char* string, int string_len, int** map_indices_to_ruleset){
	int num_matches = 0x00; 
	struct ac_node* current_node = root_node;
	for (int i = 0x00; i < string_len; i++){
		
		while(current_node && !current_node->child[string[i]]){
			current_node = current_node->failure;
		}
		
		if (current_node){
			current_node = current_node->child[string[i]];
		}
		else {
			current_node = root_node;
		}
		struct ac_node* tmp_node = current_node;

		while (tmp_node && tmp_node->end_of_word){
			(*map_indices_to_ruleset)[num_matches] = tmp_node->index; 
			num_matches++;

			tmp_node = tmp_node->failure;
			// Remove the following code if you want to find ALL strings not just one (for the IDS I want to quit at the first one I think.....)
		}
	}
	return num_matches;
}

int main(){
	unsigned char* rules[] = {"he", "she", "his", "l?ao"};
	int node_count = 1;

	int number_of_rules = sizeof(rules) / sizeof(unsigned char*);
	
	printf("Rule Number: %d\n", number_of_rules);
	
	int* map_indices_to_ruleset = (int*)malloc(number_of_rules * sizeof(int));
	struct ac_node* root_node = create_tree(rules, number_of_rules);
	unsigned char example_str[] = "hello,thisisstlmaorlma"; 
	
	
	int matches = search(root_node, example_str, sizeof(example_str) - 1, &map_indices_to_ruleset);
	
	for (int x = 0x00; x < matches; x++){
		printf("rule: %s FOUND!\n", rules[map_indices_to_ruleset[x]]);
	}

}
