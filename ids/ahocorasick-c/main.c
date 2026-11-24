#include "ahocorasick.h"
#include <stdio.h>

int main()
{
    const unsigned char *dictionary[] = {
        (unsigned char *)"he",
        (unsigned char *)"she",
        (unsigned char *)"his",
        (unsigned char *)"hers"};

    int numWords = sizeof(dictionary) / sizeof(dictionary[0]);
    ac_node *root = ahocorasick_create_trie(dictionary, numWords);

    unsigned char *text = (unsigned char *)"she looked at this example";

    int *matchIndices = NULL;
    int numMatches = ahocorasick_find_matches(root, text, &matchIndices);
    for (int i = 0; i < numMatches; i++)
    {
        printf("%s\n", dictionary[matchIndices[i]]);
    }
    free(matchIndices);
    ahocorasick_free_trei(root);
    return 0;
}
