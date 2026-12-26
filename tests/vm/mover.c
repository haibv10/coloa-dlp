/* Tries to copy a sensitive file in ways that a shell cannot.
 *
 * Usage: mover write|mmap|thread SOURCE TARGET
 *        mover pipe SOURCE -     writes to standard output
 *        mover exec SOURCE PROGRAM ARGUMENTS... */
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

static char buffer[4096];
static ssize_t len;
static char **args;

static void fail(const char *what)
{
	perror(what);
	exit(1);
}

static void read_source(void)
{
	int fd = open(args[2], O_RDONLY);

	if (fd < 0 || (len = read(fd, buffer, sizeof(buffer))) <= 0)
		fail("source");
	close(fd);
}

static void *reading_thread(void *unused)
{
	read_source();
	return unused;
}

static void *exec_thread(void *unused)
{
	read_source();
	execv(args[3], args + 3);
	fail("exec");
	return unused;
}

int main(int argc, char **argv)
{
	pthread_t thread;
	char *memory;
	int fd;

	if (argc < 4)
		return 2;
	args = argv;
	if (!strcmp(argv[1], "exec")) {
		pthread_create(&thread, NULL, exec_thread, NULL);
		pthread_join(thread, NULL);
		return 1;
	}

	if (!strcmp(argv[1], "pipe")) {
		read_source();
		return write(1, buffer, len) != len;
	}

	/* The target is open before the source is read. */
	fd = open(argv[3], O_RDWR | O_CREAT, 0600);
	if (fd < 0 || ftruncate(fd, sizeof(buffer)))
		fail("target");
	if (!strcmp(argv[1], "thread")) {
		pthread_create(&thread, NULL, reading_thread, NULL);
		pthread_join(thread, NULL);
	} else {
		read_source();
	}
	if (!strcmp(argv[1], "mmap")) {
		memory = mmap(NULL, sizeof(buffer), PROT_READ, MAP_SHARED, fd, 0);
		if (memory == MAP_FAILED)
			fail("mmap");
		if (mprotect(memory, sizeof(buffer), PROT_READ | PROT_WRITE))
			fail("mprotect");
		memcpy(memory, buffer, len);
	} else if (write(fd, buffer, len) != len) {
		fail("write");
	}
	return 0;
}
