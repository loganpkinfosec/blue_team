#include <stdio.h>


int main(){
	char val = 0x45;

	char ok = val & 0x0F;
	char lol = ok * 0x04;
	printf("%d", lol);

} 
