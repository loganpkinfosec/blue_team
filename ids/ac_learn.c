#include <stdio.h>
#include <sys/mman.h>

#define MAX_RULE_LEN 1024

typedef struct { 
	unsigned char* pointer; 
	short len; 
} 
rule_entry;   // same as ids.c

typedef struct { 
	u_int8_t root;
       	u_int8_t end_of_word;
	unsigned char* pbytes;
	int index;	
	struct ac_node* child[MAX_RULE_LEN];
	struct ac_node* failure; 
} ac_node;


void my_zerofill(void* pdst, int len){
	unsigned char* dst = (unsigned char*)pdst; 
     	while (len--){
		*dst = 0x00;
		dst++;
	}
}

ac_node* create_node(){

	ac_node* new_node = (ac_node*)mmap(NULL, sizeof(ac_node), PROT_READ | PROT_WRITE |, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	
	new_node->root = 0x00; // if this is one it is a root node. we can only have one root node 
	new_node->end_of_word = 0x00; // is this a suffix/anchor? IE does the pattern end here? 
	new_node->index = -1; // order of which the FULL words IE anchors/suffixes/end_of_words are inserted
	
	my_zerofill(new_node->child, MAX_RULE_LEN);
	
	return new_node;

}


unsigned char* rules[] = {"he", "she", "his", "lmao"};

int main(){
	root_node = 
	ac_node* nodes;
	int node_count = 1;
	
	int number_of_rules = 4;
	for (int i = 0x00; i < number_of_rules; i++){
		
	}
}
