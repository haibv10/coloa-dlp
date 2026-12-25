/* Prints a file. With "wait", first waits for a line on standard input, so that
 * a test can act on the running program. */
#include <stdio.h>
#include <string.h>

int main(int argc, char **argv)
{
	char buffer[4096];
	size_t len;
	FILE *file;

	if (argc > 2 && !strcmp(argv[2], "wait"))
		getchar();
	file = fopen(argv[1], "r");
	if (!file) {
		perror(argv[1]);
		return 1;
	}
	while ((len = fread(buffer, 1, sizeof(buffer), file)) > 0)
		fwrite(buffer, 1, len, stdout);
	return 0;
}
