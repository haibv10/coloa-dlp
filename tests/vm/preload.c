/* A library that a user tries to load into an allowed program. */
#include <unistd.h>

__attribute__((constructor)) static void loaded(void)
{
	(void)!write(1, "PRELOADED\n", 10);
}
